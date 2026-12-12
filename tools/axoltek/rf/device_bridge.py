# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Security Device Serial Bridge v2.8.1 (USB serial)
====================================================================
Communicates with the Axoltek OS v2.8.x (Purple-Team Consultancy Edition) firmware
running on the LilyGO T-Embed CC1101 Plus over USB Serial JSON-RPC (115200 baud),
and fuses 2.4 GHz device telemetry with 5 GHz / 6 GHz host Wi-Fi adapter scans.
"""

from __future__ import annotations

import ctypes
import copy
from ctypes import wintypes
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, List, Optional

MENU_LABELS = [
    "1. [Wi] Wi-Fi/Network",
    "2. [Sb] Sub-GHz RF",
    "3. [NF] NFC 13.56M",
    "4. [BL] BLE & 2.4G",
    "5. [IR] Infrared",
    "6. [bU] BadUSB HID",
    "7. [Au] Voice & Mic",
    "8. [Wk] Field Walk",
    "9. [St] Settings/OS",
]

SUBMENU_ITEMS = [
    ["1. Scan & Inspect APs", "2. Probe/EAPOL Sniff", "3. Captive Portal AP", "4. Deauth WIDS Check",
     "5. LAN Tripwire", "6. Set LAN Baseline", "7. New-Device Watch", "8. Show LAN Devices",
     "9. Net Diagnostics", "10. WireGuard VPN", "11. Travel Router", "12. [Back to Main]"],
    ["1. Cycle Band (NZ/AU)", "2. Freq Hopper Sweep", "3. Capture Remote", "4. Saved Remotes (Play)", "5. Universal Remote", "6. Spectrum View", "7. [Back to Main]"],
    ["1. Capture NFC Badge", "2. MIFARE Key Audit", "3. Saved Tags / Play", "4. Reset PN532 Bus", "5. [Back to Main]"],
    ["1. BLE Device Scan", "2. Tracker/Skimmer", "3. nRF24 MouseJack", "4. BadBLE HID Test", "5. [Back to Main]"],
    ["1. Capture IR Remote", "2. Universal Remote", "3. Saved Remotes (Play)", "4. Test Projector IR", "5. Home Remotes",
     "6. Rooms", "7. [Back to Main]"],
    ["1. Safe HID Verify", "2. Run DuckyScript", "3. Check USB Lockout", "4. Reset HID State", "5. USB SD Drive", "6. USB Mode / Build", "7. [Back to Main]"],
    ["1. Ask Ollama Voice", "2. Acoustic dB Meter", "3. RF Fox-Hunt Tone", "4. Pair BT Headset", "5. Voice Commands", "6. Wake Word On/Off", "7. [Back to Main]"],
    ["1. Mark Checkpoint", "2. Next Checkpoint", "3. Reset Walk Log", "4. Walk Summary", "5. [Back to Main]"],
    [
        "1. Connect Local WiFi",
        "2. Set Ollama IP/Host",
        "3. Set LLM API Key",
        "4. GUI Pairing Code",
        "5. Pair BT Audio/Mic",
        "6. Set Clock & Timer",
        "7. Time Zone",
        "8. Internet Radio",
        "9. Device Volume",
        "10. Add LLM / Voice",
        "11. Rotate Screen 180",
        "12. Brightness/Stealth",
        "13. Clear Captures",
        "14. Factory Reset",
        "15. Power Off Device",
        "16. Hardware Self-Test",
        "17. [Back to Main]",
    ],
]


# Firmware v2.8 feature-module RPCs: bridge action -> (allowed request keys, timeout ms).
# Request keys are forwarded only when present; secrets (key_hex, private_key,
# preshared_key) are forwarded to the device but never placed in the result.
MODULE_RPC_COMMANDS: Dict[str, Any] = {
    # 1+2 LAN Tripwire / New-Device Watch / alert sink (canary-watch)
    "canary_status": ((), 2500),
    "canary_hits": (("limit",), 2500),
    "canary_devices": (("offset", "limit", "baseline"), 3000),
    "canary_alerts": ((), 2500),
    "canary_tripwire": (("enable", "ports", "reset_ports", "banner"), 4000),
    "canary_watch": (("enable", "interval_min"), 4000),
    "canary_baseline": (("action",), 4000),
    "canary_watch_config": (("resolver", "canary_name"), 3000),
    "set_alert_sink": (("url", "key_hex", "clear"), 4000),
    "canary_test_event": ((), 6000),
    # 3-5 Net Diagnostics / WireGuard / Travel Router (net-tools)
    "net_diag": (("op", "host", "port", "count", "throughput"), 20000),
    "net_diag_target": (("host", "port", "url"), 3000),
    "wg_config": (("private_key", "peer_public_key", "preshared_key", "endpoint", "endpoint_port",
                   "address", "allowed_ips", "keepalive", "auto_connect"), 4000),
    "wg_clear": ((), 3000),
    "wg_auto": (("enabled",), 3000),
    "wg_connect": ((), 25000),   # v2.9.3 (timing audit P1-11): connect + first handshake
    "wg_disconnect": ((), 4000),
    "wg_status": ((), 2500),
    "travel_router": (("op", "minutes"), 9000),
    # 6 USB modes
    "usb_mode_info": ((), 2500),
    "usb_msc_status": ((), 2500),
    "usb_msc_start": (("writable",), 3000),
    "usb_msc_stop": ((), 3000),
    # v2.8.1 one-shot USB test session in the default build (disabled by default).
    # Serial-only and always needs a physical 2 s wheel-push hold on the device;
    # the device then reboots to the normal COM port when the session ends.
    "usb_session_start": (("mode", "minutes"), 4000),
    "usb_session_stop": ((), 3000),
    # 7+8 Offline voice commands / Sub-GHz spectrum (receive-only)
    "spectrum_presets": ((), 2500),
    "spectrum_sweep": (("preset", "start_mhz", "stop_mhz", "bins"), 9000),
    "voice_status": ((), 2500),
    "voice_wake": (("enable",), 9000),
    "voice_config": (("mic_gain",), 2500),
    # v2.9: navigate:true drives the spoken path (same screen as the menu); still serial-only.
    "voice_simulate": (("id", "navigate"), 6000),
}

# Firmware v2.9 RunScreen / tutorial / analysis / self-test RPCs: action -> (allowed keys, timeout ms).
# They share the JSON-line serial / HTTP /rpc envelope; HTTP still needs the session token.
V29_RPC_COMMANDS: Dict[str, Any] = {
    "run_status": ((), 2500),
    "run_specs": ((), 3000),
    "run_stop": ((), 2500),
    "run_start": (("menu", "sub"), 3000),
    "ui_goto": (("menu", "sub", "run"), 3000),
    "selftest": (("ble_mode",), 30000),
    "analysis_list": ((), 3000),
    "analysis_get": (("index", "id"), 3000),
    "subghz_classify": (("presses", "freq"), 45000),
    # v2.9.3: IR teach & test. start only captures; every send and the YES / NO answer are
    # physical presses on the device (the firmware refuses them over RPC).
    "ir_teach": (("op", "device_class"), 3000),
    # v2.9.3: screenshot privacy mode (PIN / IP / SSIDs / MACs / UIDs masked on screen, RAM only).
    "privacy_mode": (("on", "fixed_clock"), 2500),
    # v2.9.4: enter / leave Bluetooth mode (the device restarts; nothing is started or sent).
    "ble_mode_enter": ((), 3000),
    "ble_mode_exit": ((), 3000),
    # v2.9.5 Smart Home Assist A0: read-only foundations status (homefs, vault store, gate, region).
    "home_info": ((), 4000),
    # v2.9.5 A0 (P06): PC clock -> device (USB serial only; the epoch is always this PC's clock).
    "set_time": ((), 3000),
    # v2.9.5 A0 (3.19): region change = USB serial + the typed region name + a PHYSICAL press on
    # the device ("pending_physical_confirm"); refused over Wi-Fi /rpc by the firmware too.
    "tx_region_set": (("region", "confirm"), 3000),
    # v2.9.5 A0: format homefs (typed words + a physical press); only for a corrupt homefs.
    "homefs_format": (("confirm",), 3000),
    # v2.9.6 Smart Home Assist A1 (IR02 / IR05): Find my code. list / status read; start only OPENS
    # the device screen (every candidate send is a physical wheel press and every YES / NO answer
    # is given on the device; the firmware refuses both over RPC and never auto-advances).
    "find_code": (("op", "class", "brand"), 3000),
    # v2.9.8 R1: categorised universal-remote power sweep. list / status read; start only STAGES the
    # device START card (the sweep begins with a physical wheel press there; YES / NO and the
    # "which one" re-sends happen on the device too); cancel ends it without sending.
    "universal_sweep": (("op", "class"), 3000),
    # v2.9.9 R2 (U1): heat pump / AC remote. list / status read; stage (a full state for one installed heat
    # pump remote) and setup (the brand > family > OFF test wizard) only OPEN the device screen: every send is
    # a physical wheel press there. frame only BUILDS the state bytes for the golden-frame acceptance check.
    "climate": (("op", "id", "brand", "state", "protocol", "model"), 4000),
    # Installed appliance profiles on homefs (USB serial only; nothing here transmits).
    "home_list": ((), 4000),
    "home_get": (("id",), 6000),
    "home_delete": (("id",), 4000),
    # Bridge-level: validated profile -> chunked home_put upload (SHA-256 checked on the device).
    "home_install": (("profile",), 4000),
    # v2.9.7 Smart Home Assist A2 (IR09 / C8): rooms (list + assignment) and the IR range-test results.
    # USB serial only; storage only: none of them transmits.
    "home_rooms": ((), 4000),
    "home_set_room": (("id", "room"), 5000),
    "home_range": ((), 4000),
}
# v2.9.5 A0: commands whose accepted reply waits for a physical press on the device.
V29_PENDING_OK_ACTIONS = frozenset({"tx_region_set", "homefs_format"})
TX_REGIONS = ("NZ", "AU", "EU", "GB", "US")
HOMEFS_FORMAT_WORDS = "FORMAT HOMEFS"

# v2.9.4 Bluetooth mode: BLE fits in internal RAM only when the device boots without ESP-SR,
# so a BLE item in normal mode (and a voice / Wi-Fi item in Bluetooth mode) answers
# {"restarting":true, "restarting_for_ble":..., "expect_seq":N, ...} and restarts. The bridge
# then waits for the SAME USB port to come back, re-pairs the way it was paired (USB AUTO; a
# Wi-Fi PIN session needs the PIN again), and follows run_status until run.last.seq >= N.
DEVICE_RESTART_WAIT_S = 45.0          # boot + USB CDC re-enumeration, with margin
DEVICE_RESTART_SETTLE_S = 2.0         # the device restarts ~0.4 s after its reply
DEVICE_RESTART_POLL_S = 1.0
DEVICE_RESTART_RUN_MARGIN_S = 25.0    # after reconnect: run window + this for run.last.seq
IR_TEACH_OPS = ("status", "start", "cancel")
FIND_CODE_OPS = ("status", "list", "start", "cancel")
UNIVERSAL_SWEEP_OPS = ("status", "list", "start", "cancel")
CLIMATE_OPS = ("status", "list", "stage", "setup", "cancel", "frame")
_HOME_ID_RE = re.compile(r"[a-z0-9_]{1,32}")
IR_TEACH_DEVICE_CLASSES = ("consumer", "tv", "access", "alarm", "other")
# Read-only (plus the safety stop) may use the HTTP /rpc fallback. run_stop only ever stops or
# drops a queued launch, so it is allowed wherever the device answers.
V29_HTTP_OK_ACTIONS = frozenset({"run_status", "run_specs", "run_stop", "analysis_list", "analysis_get",
                                 "home_info"})
# Everything that starts a run / screen, navigates or reads the framebuffer is USB serial only.
V29_SERIAL_ONLY_ACTIONS = frozenset(a for a in V29_RPC_COMMANDS if a not in V29_HTTP_OK_ACTIONS) | {"screen_capture"}
# Synchronous RPCs that run on the device RunScreen: the bridge keeps the reply window open while
# the device reports the run as active (the user may extend it with +30 s turns), up to the
# firmware's 10 minute cap.
RUN_SCREEN_SYNC_COMMANDS = frozenset({"wifi_promisc", "subghz_scan", "nfc_scan", "ble_scan", "nrf24_sweep",
                                      "ir_rx", "universal_remote", "selftest", "subghz_classify",
                                      # v2.9.3 (timing audit 1b): these run on the RunScreen too now
                                      "wifi_scan", "subghz_hop", "mic_listen", "ntp_sync"})
RUN_MAX_S = 600.0
RUN_MIN_MS = 300
# Once a command has been written over USB, a missing reply does not mean it did not run. Only these
# read-only queries may then be repeated over the Wi-Fi pairing AP; anything else is reported as
# "no reply over USB; the command may have run" instead of being sent a second time.
HTTP_RESEND_READ_ONLY_CMDS = frozenset({"status", "run_status", "run_specs", "wifi_list", "tz_list", "radio_list",
                                        "pack_list", "saved_vault_list", "field_log_get", "analysis_get"})
# v2.9.3 (timing audit 1b): the firmware RUN_SPECS table is the single source of truth for
# capture durations. The bridge fetches run_specs once per session (rpc_defaults) and derives
# every reply window from it. This mirror of the v2.9.3 table is used ONLY when the device
# cannot answer run_specs (older firmware); the pre-2.9.3 short windows (1.2-2 s) are gone.
RUN_SPEC_FALLBACK_MS: Dict[str, int] = {
    "wifi_promisc": 120000,   # 0/1 Probe/EAPOL sniff
    "subghz_scan": 30000,     # 1/2 capture
    "nfc_scan": 15000,        # 2/0 read
    "ble_scan": 15000,        # 3/0 BLE scan
    "nrf24_sweep": 30000,     # 3/2 nRF24 sweep (passes to the deadline)
    "ir_rx": 20000,           # 4/0 IR capture
    "mic_listen": 5000,       # RPC-only mic window
    "subghz_hop": 6000,       # 500 ms x 4 bands x 3 passes
}
# Reply windows of the RunScreen commands that have no duration_ms of their own.
WIFI_SCAN_PASSES = 3
WIFI_SCAN_TIMEOUT_MS = 12000      # 3 passes (active 150 / passive 260 / active 150 ms per channel)
NTP_SYNC_TIMEOUT_MS = 13000       # device waits up to 10 s
# Outcomes that count as an assessed check (anything else is a fault / partial run).
ASSESSED_OUTCOMES = frozenset({"DONE", "NOTHING FOUND"})
FAULTED_OUTCOMES = frozenset({"ERROR", "STOPPED"})
# v2.9.2: IR frame details the firmware reports for ir_rx / ir_tx / play_saved_remote.
IR_RESULT_FIELDS = ("protocol_id", "bits", "address", "command", "carrier_hz", "repeats", "period_ms",
                    "frames_heard", "repeat_code_heard", "edges")
# Carrier retry choices accepted by the firmware (anything else is refused there too).
IR_CARRIER_CHOICES = (36000, 38000, 40000, 56000)


def _ir_carrier_param(params: Dict[str, Any]) -> int:
    """carrier_hz from a request (Hz or kHz), 0 when absent; ValueError when not offered."""
    raw = params.get("carrier_hz") if isinstance(params, dict) else None
    if raw in (None, "", 0, "0", "auto"):
        return 0
    try:
        hz = int(float(raw))
    except (TypeError, ValueError):
        raise ValueError("carrier_hz must be one of 36000, 38000, 40000, 56000")
    if hz < 1000:
        hz *= 1000
    if hz not in IR_CARRIER_CHOICES:
        raise ValueError("carrier_hz must be one of 36000, 38000, 40000, 56000")
    return hz
RUN_OUTCOMES = ("DONE", "NOTHING FOUND", "ERROR", "STOPPED", "NONE")
# Keys that never leave the bridge in a v2.9 result (PINs, tokens, keys, passwords).
_RESULT_SECRET_KEYS = frozenset({"pair_code", "session_token", "session_ttl_s", "working_key", "nfc_working_key",
                                 "key_hex", "private_key", "preshared_key", "api_key", "llm_key", "pass",
                                 "password", "wifi_pass", "passphrase", "psk"})
_ANALYSIS_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,40}$")
SUBGHZ_RX_BANDS_MHZ = ((300.0, 348.0), (387.0, 464.0), (779.0, 928.0))


def strip_result_secrets(obj: Any) -> Any:
    """Deep copy of ``obj`` without PIN / token / key / password fields."""
    if isinstance(obj, dict):
        return {k: strip_result_secrets(v) for k, v in obj.items() if str(k).lower() not in _RESULT_SECRET_KEYS}
    if isinstance(obj, list):
        return [strip_result_secrets(v) for v in obj]
    return obj


def rgb565be_to_png(data: bytes, width: int, height: int) -> bytes:
    """Encode a big-endian RGB565 frame (as streamed by screen_capture) as an 8-bit RGB PNG."""
    import struct
    import zlib
    if len(data) != width * height * 2:
        raise ValueError("frame size does not match width x height x 2")
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter: none
        row = data[y * width * 2:(y + 1) * width * 2]
        for x in range(width):
            v = (row[2 * x] << 8) | row[2 * x + 1]
            raw += bytes((((v >> 11) & 0x1F) * 255 // 31, ((v >> 5) & 0x3F) * 255 // 63, (v & 0x1F) * 255 // 31))

    def chunk(tag: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b"")
_MODULE_OK_STATUSES = ("ok", "pending", "pending_confirm")
_SECRET_PARAM_KEYS = ("key_hex", "private_key", "preshared_key")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# Secret-bearing RPCs travel ONLY over the USB serial link, never over the plain-HTTP
# pairing-AP fallback (the firmware refuses them there anyway, but the secret would
# already have crossed the air unencrypted).
SECRET_SERIAL_ONLY_ACTIONS = frozenset({"wg_config", "set_alert_sink"})
# P3 security: bridge-level commands that carry a secret (Wi-Fi password, LLM / voice API key)
# follow the same USB-serial-only rule (wifi_llm_config only when it carries api_key).
SECRET_SERIAL_ONLY_COMMANDS = frozenset({"save_wifi", "save_secret"})
# save_secret targets the GUI may write (anything else is refused before it is sent).
SAVE_SECRET_TARGETS = frozenset({"llm_key"})
# Read-only module RPCs: the only ones that may use the plain-HTTP pairing-AP fallback.
# travel_router is read-only only with op=status (see module_rpc_is_serial_only).
READ_ONLY_MODULE_ACTIONS = frozenset({
    "canary_status", "canary_hits", "canary_devices", "canary_alerts", "net_diag", "wg_status",
    "usb_mode_info", "usb_msc_status", "spectrum_presets", "spectrum_sweep", "voice_status",
})
# Every other (state-changing) module RPC travels ONLY over USB serial: the pairing AP is
# open and unauthenticated, so persistent config changes must never be sent across it.
MUTATING_SERIAL_ONLY_ACTIONS = frozenset(
    a for a in MODULE_RPC_COMMANDS if a not in READ_ONLY_MODULE_ACTIONS and a != "travel_router"
)


_PYSERIAL_WARNED = False

def _warn_no_pyserial() -> None:
    """Off Windows, USB serial needs the optional pyserial package; say so once instead of silently
    falling back to the Wi-Fi pairing AP."""
    global _PYSERIAL_WARNED
    if not _PYSERIAL_WARNED:
        _PYSERIAL_WARNED = True
        print("[device] USB serial needs the optional 'pyserial' package on this OS (pip install pyserial); "
              "falling back to the Wi-Fi pairing AP.", file=sys.stderr)


def module_rpc_is_serial_only(action: str, params: Optional[Dict[str, Any]] = None) -> bool:
    """True when a module RPC must not use the plain-HTTP pairing-AP fallback."""
    if action in SECRET_SERIAL_ONLY_ACTIONS or action in MUTATING_SERIAL_ONLY_ACTIONS:
        return True
    if action == "travel_router":
        op = str((params or {}).get("op") or "status").strip().lower()
        return op != "status"
    return False
# Espressif USB ids: 0x1001 = ESP32-S3 hardware USB-Serial/JTAG (default build),
# 0x0002 = TinyUSB CDC+MSC composite (optional axoltek_usb_tools build).
ESPRESSIF_VID = 0x303A
ESP_USB_JTAG_PID = 0x1001
ESP_TINYUSB_PID = 0x0002
# Default bridge port: find the device by its Espressif VID/PID (no fixed COM number).
AUTO_PORT = "auto"
# Listen-only checks that feed the wireless score; until one has succeeded the GUI
# shows "Not assessed" instead of a default 10/10.
ASSESSMENT_ACTIONS = frozenset({"wifi_scan", "wifi_promisc", "subghz_scan", "subghz_hop", "nfc_scan",
                                "ble_scan", "nrf24_sweep", "spectrum_sweep"})


#: v2.9.4 (task B): commands whose "id" field is a PARAMETER (a record id), not a correlation id.
RPC_ID_IS_PARAMETER = frozenset({"analysis_get"})


def rpc_reply_matches(obj: Any, cmd: str, req_id: Any = None) -> bool:
    """v2.9.4 (task B): True when ``obj`` is the reply to the request ``cmd`` (/ ``req_id``).

    Contract-2 firmware tags every reply line with the request's ``cmd`` (``req_cmd`` when a
    handler answered under another name, e.g. canary_ui for a forwarded ui_input) and echoes a
    client ``id``. A line with another cmd / id is a LATE reply to an earlier command and must
    be discarded, never read as this command's answer. A reply without any cmd (older firmware)
    is accepted, as before."""
    if not isinstance(obj, dict) or "evt" in obj:
        return False
    if req_id is not None and cmd not in RPC_ID_IS_PARAMETER and "id" in obj:
        return obj.get("id") == req_id
    rc = obj.get("req_cmd") or obj.get("cmd")
    if rc is None or not cmd:
        return True
    return rc == cmd or obj.get("cmd") == cmd


def _req_id_of(payload: Dict[str, Any]) -> Any:
    cmd = str((payload or {}).get("cmd") or "")
    return None if cmd in RPC_ID_IS_PARAMETER else (payload or {}).get("id")


def _num_or_none(v: Any) -> Optional[int]:
    """An integer the device reported, or None (never a made-up default)."""
    if isinstance(v, bool) or v is None or v == "":
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# v2.9.5: sub-GHz capture policy. A saved RF remote is playable only when it was verified
# FIXED (2-3 identical, complete presses). ROLLING / UNKNOWN entries (and every RF entry saved
# by firmware older than v2.9.5, which has no rf_class) are evidence only.
SAVED_REMOTE_EVIDENCE_NOTE = "Kept as evidence only - rolling/unknown codes are never replayed."


def saved_remote_playable(entry: Dict[str, Any]) -> bool:
    """True when a saved_vault_list entry may be played (RF: FIXED only; IR: not truncated)."""
    if not isinstance(entry, dict):
        return False
    if entry.get("is_ir"):
        return entry.get("playable", not entry.get("truncated", False)) is not False
    return str(entry.get("rf_class") or "UNKNOWN").upper() == "FIXED" and entry.get("playable", True) is not False


class DeviceRejected(RuntimeError):
    """A device reply with a non-OK status. ``reason`` carries the firmware code
    (e.g. ``serial_only``, ``busy``, ``invalid_port``) so callers can show a
    translated message without parsing the text."""

    def __init__(self, message: str, reason: str = ""):
        super().__init__(message)
        self.reason = reason


# v2.8.1 HTTP /rpc authentication header and token format (128-bit hex).
WIFI_SESSION_HEADER = "X-Axoltek-Session"
_SESSION_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

DEVICE_EVENT_TYPES = ("canary_hit", "new_device", "arp_spoof", "dns_hijack", "captive_change", "test")


def extract_device_event(obj: Any) -> Optional[Dict[str, Any]]:
    """Return the event object if ``obj`` is an unsolicited firmware line
    ``{"evt": {...}}`` (device event contract v1), else None."""
    if isinstance(obj, dict) and "status" not in obj and isinstance(obj.get("evt"), dict):
        evt = obj["evt"]
        if evt.get("type") in DEVICE_EVENT_TYPES:
            return evt
    return None


def sign_device_event_body(key_hex: str, body: bytes) -> str:
    """X-Axoltek-Signature for /v1/device-events: hex(HMAC-SHA256(key, raw body))."""
    if not _HEX64.fullmatch(key_hex or ""):
        raise ValueError("key_hex must be 64 hex characters")
    return hmac.new(bytes.fromhex(key_hex), body, hashlib.sha256).hexdigest()


def forward_device_event(evt: Dict[str, Any], sink_url: str, key_hex: str, timeout_s: float = 4.0) -> Dict[str, Any]:
    """POST a serial-captured device event to the platform alert service exactly as the
    device would (same body, same HMAC header). The service's (device_id, boot, seq)
    replay check makes a duplicate of a device-POSTed event harmless."""
    import urllib.request
    url = sink_url.rstrip("/")
    if not url.endswith("/v1/device-events"):
        url += "/v1/device-events"
    if not url.startswith(("http://", "https://")):
        raise ValueError("sink_url must be http(s)")
    body = json.dumps(evt, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-Axoltek-Signature": sign_device_event_body(key_hex, body),
    })
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as r:
            return {"ok": 200 <= r.status < 300, "http_status": r.status}
    except Exception as exc:  # network / HTTP error: report, never raise into the poll loop
        return {"ok": False, "error": type(exc).__name__}


class _Win32SerialPort:
    """Zero-dependency Win32 kernel32 serial transport for ESP32-S3 USB CDC."""

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    SETRTS = 3
    CLRRTS = 4
    SETDTR = 5
    CLRDTR = 6

    class COMMTIMEOUTS(ctypes.Structure):
        _fields_ = [
            ("ReadIntervalTimeout", wintypes.DWORD),
            ("ReadTotalTimeoutMultiplier", wintypes.DWORD),
            ("ReadTotalTimeoutConstant", wintypes.DWORD),
            ("WriteTotalTimeoutMultiplier", wintypes.DWORD),
            ("WriteTotalTimeoutConstant", wintypes.DWORD),
        ]

    def __init__(self, port: str, timeout_ms: int = 2200, on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
                 toggle_lines: bool = True):
        self.port = port
        self.toggle_lines = toggle_lines
        self.timeout_ms = timeout_ms
        self.on_event = on_event
        self.k32 = ctypes.windll.kernel32
        self.handle = None

    def __enter__(self):
        dev_path = f"\\\\.\\{self.port}"
        self.k32.CreateFileW.restype = wintypes.HANDLE
        h = self.k32.CreateFileW(
            dev_path,
            self.GENERIC_READ | self.GENERIC_WRITE,
            0,
            None,
            self.OPEN_EXISTING,
            0,
            None,
        )
        if h == self.INVALID_HANDLE_VALUE or not h:
            raise OSError(f"Cannot open serial port {self.port}")
        self.handle = h

        # Enable DTR & clear RTS for ESP32-S3 USB-CDC console wakeup without triggering chip reset.
        # The TinyUSB tools build (PID 0x0002) is left exactly as the driver opened it.
        if self.toggle_lines:
            self.k32.EscapeCommFunction(self.handle, self.SETDTR)
            self.k32.EscapeCommFunction(self.handle, self.CLRRTS)
            time.sleep(0.08)

        timeouts = self.COMMTIMEOUTS(50, 10, self.timeout_ms, 10, 1000)
        self.k32.SetCommTimeouts(self.handle, ctypes.byref(timeouts))
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.handle:
            self.k32.CloseHandle(self.handle)
            self.handle = None

    def request_json(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self.handle:
            return None
        buf = ctypes.create_string_buffer(1024)
        read_bytes = wintypes.DWORD(0)

        raw_cmd = (json.dumps(payload) + "\n").encode("utf-8")
        written = wintypes.DWORD(0)
        self.k32.WriteFile(self.handle, raw_cmd, len(raw_cmd), ctypes.byref(written), None)

        deadline = time.time() + (self.timeout_ms / 1000.0)
        accum = b""
        while time.time() < deadline:
            ok = self.k32.ReadFile(self.handle, buf, 512, ctypes.byref(read_bytes), None)
            if ok and read_bytes.value > 0:
                accum += buf.raw[: read_bytes.value]
                *complete, accum = accum.split(b"\n")
                for line in complete:
                    s = line.decode("utf-8", errors="replace").strip()
                    if s.startswith("{") and s.endswith("}"):
                        try:
                            obj = json.loads(s)
                        except Exception:
                            continue
                        evt = extract_device_event(obj)
                        if evt is not None:
                            if self.on_event:
                                self.on_event(evt)
                            continue
                        if not rpc_reply_matches(obj, str(payload.get("cmd") or ""), _req_id_of(payload)):
                            continue        # v2.9.4: late reply to an earlier command
                        return obj
                s = accum.decode("utf-8", errors="replace").strip()
                if s.startswith("{") and s.endswith("}"):
                    try:
                        obj = json.loads(s)
                    except Exception:
                        obj = None
                    if obj is not None and extract_device_event(obj) is None and \
                            rpc_reply_matches(obj, str(payload.get("cmd") or ""), _req_id_of(payload)):
                        return obj
            else:
                time.sleep(0.03)
        return None


class AxoltekDeviceBridge:
    """Thread-safe hardware bridge for the Axoltek Security Device (USB serial + Offline Wi-Fi Pair 192.168.4.1).

    ``preferred_port`` is "auto" by default: the Espressif USB port is found by its VID/PID and the
    offline Wi-Fi pairing AP is the fallback. A named port (for example "COM3" or "/dev/ttyACM0")
    pins the bridge to that port only."""

    # v2.9 keepalive for synchronous RunScreen RPCs: ask run_status this long before the reply
    # deadline, at most once per gap.
    KEEPALIVE_LEAD_S = 1.5
    KEEPALIVE_GAP_S = 3.0

    def __init__(self, preferred_port: Optional[str] = AUTO_PORT, wifi_pair_url: str = "http://192.168.4.1"):
        self.preferred_port = str(preferred_port or AUTO_PORT)
        # Auto mode: VID/PID port detection plus the offline pairing-AP fallback.
        self.auto_port = self.preferred_port.strip().lower() == AUTO_PORT
        self.wifi_pair_url = wifi_pair_url.rstrip("/")
        self.transport_mode = "auto"  # 'auto' | 'usb' | 'wifi_ap'
        self._lock = threading.RLock()
        self.cached_networks: List[Dict[str, Any]] = []
        # v2.8: unsolicited {"evt":...} lines seen on the serial link (newest last).
        self.device_events: deque = deque(maxlen=200)
        self._event_listeners: List[Callable[[Dict[str, Any]], None]] = []
        # Port open policy: True when the detected port is the TinyUSB composite (PID
        # 0x0002), which is opened without toggling DTR/RTS (a DTR/RTS sequence there
        # can reboot the device into the ROM bootloader).
        self.port_no_toggle = False
        self.detected_usb_pid: Optional[int] = None
        # Assessment checks that completed successfully this session (outcome DONE or NOTHING
        # FOUND, or a firmware that reports no outcome). v2.9.3 (timing audit 1d): a check that
        # ended ERROR / STOPPED goes to faulted_checks instead and is reported "not evaluated".
        self.assessed_checks: set = set()
        self.faulted_checks: Dict[str, Dict[str, Any]] = {}
        # v2.9.3 (timing audit 1b): run_specs fetched once per session (None = not fetched).
        self._run_specs: Optional[Dict[str, Any]] = None
        self._run_specs_version: Optional[str] = None
        # v2.8.1: per-pairing session token for the HTTP /rpc transport (Wi-Fi AP,
        # LAN or USB-NCM). Issued by the device after the on-screen PIN is verified;
        # kept in memory only (never persisted, logged, merged into state or
        # returned to callers) and bound to the URL it was issued for.
        self._wifi_session_token: Optional[str] = None
        self._wifi_token_url: str = ""
        # v2.9: the serial port of a synchronous RPC that is still waiting for its reply. A Stop
        # or a progress poll from another thread is written onto this open port (the device
        # serves it from its RunScreen pump) instead of waiting for the bridge lock.
        self._inflight_serial: Any = None
        self._inflight_cmd: str = ""
        self._write_lock = threading.Lock()
        self._inject_lock = threading.Lock()
        self._inj_status = 0
        self._inj_stop = 0
        self._last_run_status: Optional[Dict[str, Any]] = None
        self._last_run_status_at = 0.0
        self._paired_via = ""              # v2.9.4: "usb_auto" | "pin" | "" (re-pair after a restart)
        self.state: Dict[str, Any] = {
            "connected": False,
            "port": "" if self.auto_port else self.preferred_port,
            "pairing_mode": "USB + Offline Wi-Fi AP (Axoltek-Field-Pair)",
            "offline_pair_ap": "Axoltek-Field-Pair (192.168.4.1)",
            "app": "Axoltek OS",
            "version": "",                  # filled from the device status reply
            "brand": "axoltek.net",
            "mascot": "Axoltek",
            "rotation": 3,
            "chip": "",                     # filled from the device status reply
            "mac": "",
            # None until the device reports a reading (the GUI shows "-"): never a made-up value.
            "battery_pct": None,
            "battery_mv": 0,
            "battery_current_ma": 0,
            "battery_charging": False,
            "battery_plugged": False,
            "time_synced": False,
            "timezone": "",                 # filled from the device status reply
            "timezone_posix": "",
            "llm_provider": "ollama",
            "radio_playing": False,
            "radio_station": "",
            "radio_nowplaying": "",
            "radio_volume": 12,
            "selected_menu": 0,
            "submenu_open": False,
            "submenu_idx": 0,
            "menu_title": MENU_LABELS[0],
            "cc1101_ready": False,
            "cc1101_freq_mhz": 433.92,
            "subghz_rssi_dbm": None,   # v2.9.3 (1d): None until measured (GUI shows "-")
            "nrf24_ready": False,
            "pn532_ready": False,
            "ambient_db_spl": None,
            "voice_detected": False,
            "fox_hunt_active": False,
            "evil_portal_active": False,
            "probe_requests": 0,
            "eapol_frames": 0,
            "deauth_frames": 0,
            "last_prompt": "",
            "last_subghz": {
                "freq_mhz": 433.92,      # tuned frequency (configuration, not a reading)
                "peak_rssi_dbm": None,
                "signal_captured": False,
                "code_hex": None,
                "bit_length": None,
                "encoding": "",
            },
            "last_nfc": {
                "detected": False,
                "uid_hex": "NONE",
                "card_type": "Ready (Tap 13.56MHz Badge)",
                "cloneable_risk": False,
                "default_keys_vulnerable": False,
            },
            "last_ble": {
                "total_devices": None,
                "tracker_count": None,
                "skimmer_candidates": None,
                "strongest_device": None,
                "strongest_rssi": None,
            },
            "last_nrf24": {
                "peak_channel": None,
                "active_channels": None,
                "dongle_candidate": False,
                "decoded_frames": 0,       # v2.9.3 (P1-10): energy-only sweep never decodes frames
            },
            "last_ir": {
                "code_hex": None,
                "protocol": None,
            },
            "field_checkpoints": [
                {"step": 1, "name": "1. Street Boundary", "completed": False, "rssi_dbm": None, "subghz_peak_dbm": None, "alert": False},
                {"step": 2, "name": "2. Reception / NFC", "completed": False, "rssi_dbm": None, "subghz_peak_dbm": None, "alert": False},
                {"step": 3, "name": "3. Workstations/HID", "completed": False, "rssi_dbm": None, "subghz_peak_dbm": None, "alert": False},
                {"step": 4, "name": "4. Gate / Garage RF", "completed": False, "rssi_dbm": None, "subghz_peak_dbm": None, "alert": False},
                {"step": 5, "name": "5. Server / Comms Rm", "completed": False, "rssi_dbm": None, "subghz_peak_dbm": None, "alert": False},
            ],
        }

    @staticmethod
    def _espressif_ports() -> Dict[str, int]:
        """Map COM port -> USB PID for enumerated Espressif (VID 0x303A) devices: the
        default USB-Serial/JTAG (0x1001) and the TinyUSB tools build (0x0002). Uses
        pyserial's port list when present, else the Windows registry. Never opens a port."""
        found: Dict[str, int] = {}
        try:
            from serial.tools import list_ports  # type: ignore
            for p in list_ports.comports():
                if getattr(p, "vid", None) == ESPRESSIF_VID and getattr(p, "pid", None) in (ESP_USB_JTAG_PID, ESP_TINYUSB_PID):
                    found[str(p.device)] = int(p.pid)
        except Exception:
            pass
        if found or os.name != "nt":
            return found
        try:
            import winreg
            for pid in (ESP_USB_JTAG_PID, ESP_TINYUSB_PID):
                base = "SYSTEM\\CurrentControlSet\\Enum\\USB\\VID_%04X&PID_%04X" % (ESPRESSIF_VID, pid)
                try:
                    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
                except OSError:
                    continue
                i = 0
                while True:
                    try:
                        inst = winreg.EnumKey(root, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        dp = winreg.OpenKey(root, inst + "\\Device Parameters")
                        name, _ = winreg.QueryValueEx(dp, "PortName")
                        winreg.CloseKey(dp)
                        if str(name).upper().startswith("COM"):
                            found[str(name)] = pid
                    except OSError:
                        continue
                winreg.CloseKey(root)
        except Exception:
            pass
        return found

    def _note_port_pid(self, port: Optional[str], esp: Dict[str, int]) -> None:
        pid = esp.get(port) if port else None
        self.detected_usb_pid = pid
        self.port_no_toggle = pid == ESP_TINYUSB_PID

    def detect_port(self) -> Optional[str]:
        """Detect ESP32-S3 USB Serial Device port on Windows.

        v2.8: also accepts the optional TinyUSB tools build (VID 0x303A, PID 0x0002),
        which enumerates as a NEW COM port; that port is flagged so it is opened
        without toggling DTR/RTS."""
        if os.name == "nt":
            try:
                import winreg
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM")
                ports = []
                i = 0
                while True:
                    try:
                        _, val, _ = winreg.EnumValue(key, i)
                        ports.append(str(val))
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
                esp = {p: pid for p, pid in self._espressif_ports().items() if p in ports}
                if self.preferred_port in ports:
                    self._note_port_pid(self.preferred_port, esp)
                    return self.preferred_port
                if esp and self.auto_port:
                    # Auto mode matches the Espressif VID/PID only (never an unrelated serial
                    # port). Prefer the default build's port, then the TinyUSB tools build.
                    best = sorted(esp, key=lambda p: (esp[p] != ESP_USB_JTAG_PID, p))[0]
                    self._note_port_pid(best, esp)
                    return best
            except Exception:
                pass
        return None

    def _open_serial(self, serial_mod: Any, port: str, timeout_s: float) -> Any:
        """Open a pyserial port. For the TinyUSB build the line states are fixed BEFORE
        open (DTR on so the CDC reports 'connected', RTS off) and never changed after."""
        if self.port_no_toggle:
            ser = serial_mod.Serial()
            ser.port = port
            ser.baudrate = 115200
            ser.timeout = timeout_s
            ser.dtr = True
            ser.rts = False
            ser.open()
            return ser
        ser = serial_mod.Serial(port, 115200, timeout=timeout_s)
        ser.dtr = True
        ser.rts = False
        return ser

    def send_rpc(self, payload: Dict[str, Any], timeout_ms: int = 2400, serial_only: bool = False,
                 keepalive: bool = False) -> Optional[Dict[str, Any]]:
        """Send JSON-RPC command over USB serial or Offline Wi-Fi Pairing AP (192.168.4.1).

        ``serial_only=True`` (secret-bearing RPCs) disables the plain-HTTP pairing-AP
        fallback: the payload goes over USB serial or not at all.

        ``keepalive=True`` (v2.9 RunScreen commands): near the reply deadline the bridge asks
        the device for ``run_status`` on the same open port and keeps waiting while the run is
        still active (a user may extend it on the device), up to the firmware's 10 min cap."""
        with self._lock:
            resp = None
            port = self.detect_port() if self.transport_mode != "wifi_ap" else None
            serial_sent = False   # v2.9.3: the command reached the device over USB

            if port:
                self.state["port"] = port
                self.state["pairing_mode"] = f"USB Serial ({port})"
                try:
                    import serial  # type: ignore
                    read_s = min(timeout_ms / 1000.0, 0.5) if keepalive else timeout_ms / 1000.0
                    with self._open_serial(serial, port, read_s) as ser:
                        # Keep any {"evt":...} lines already queued before discarding stale input.
                        self._drain_buffered_events(ser)
                        serial_sent = True
                        resp = self._serial_exchange(ser, payload, timeout_ms, keepalive)
                except ImportError:
                    if os.name == "nt":
                        try:
                            with _Win32SerialPort(port, timeout_ms=timeout_ms, on_event=self._record_device_event,
                                                  toggle_lines=not self.port_no_toggle) as wp:
                                serial_sent = True
                                resp = wp.request_json(payload)
                        except Exception as exc:
                            self.state["last_transport_error"] = f"serial: {type(exc).__name__}"
                            resp = None
                    else:
                        self.state["last_transport_error"] = "serial: pyserial is not installed"
                        _warn_no_pyserial()
                except Exception as exc:
                    self.state["last_transport_error"] = f"serial: {type(exc).__name__}"
                    resp = None

            # v2.9.3 (timing audit 1b): a command that already went out over USB is re-sent over HTTP only
            # when it is a read-only query. A RunScreen command re-sent while the device was busy with the
            # first copy hit the busy gate (false failure, or a second run); a state-changing command could
            # run twice.
            cmd_name = str(payload.get("cmd") or "")
            no_http_resend = serial_sent and (cmd_name in RUN_SCREEN_SYNC_COMMANDS
                                              or cmd_name not in HTTP_RESEND_READ_ONLY_CMDS)
            if resp is None and no_http_resend:
                self.state["last_transport_error"] = (f"no reply over USB to '{cmd_name}'; the command may have run, "
                                                      "so it was not sent again over Wi-Fi")

            # Fallback or explicit Offline Wi-Fi Pairing AP (192.168.4.1:80 — Zero Internet needed)
            if resp is None and not serial_only and not no_http_resend and self.transport_mode in ("auto", "wifi_ap") \
                    and self.auto_port:
                try:
                    import urllib.error
                    import urllib.request
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    headers = {"Content-Type": "application/json"}
                    token = self._session_token_for(self.wifi_pair_url)
                    if token:
                        headers[WIFI_SESSION_HEADER] = token
                    req = urllib.request.Request(
                        f"{self.wifi_pair_url}/rpc",
                        data=json.dumps(payload).encode("utf-8"),
                        headers=headers,
                        method="POST",
                    )
                    try:
                        with opener.open(req, timeout=timeout_ms / 1000.0) as r:
                            resp = json.loads(r.read().decode("utf-8"))
                    except urllib.error.HTTPError as http_err:
                        # v2.8.1: 401 {"status":"auth_required"} -> pair with the PIN again.
                        resp = self._parse_http_error_body(http_err)
                    if isinstance(resp, dict):
                        if resp.get("status") == "auth_required":
                            self._clear_session_token()
                        self.state["connected"] = True
                        self.state["port"] = self.wifi_pair_url.replace("http://", "")
                        self.state["pairing_mode"] = f"Offline Wi-Fi AP ({self.wifi_pair_url})"
                except Exception:
                    if not port:
                        self.state["connected"] = False

            self.state["connected"] = isinstance(resp, dict)
            if isinstance(resp, dict):
                self._merge_status_fields(resp)
            return resp

    # ---- v2.9 synchronous RunScreen RPCs: reply window, injected Stop / progress polls ----
    def _serial_write(self, ser: Any, payload: Dict[str, Any]) -> None:
        with self._write_lock:
            ser.write((json.dumps(payload) + "\n").encode("utf-8"))
            ser.flush()

    def _consume_injected_reply(self, obj: Dict[str, Any]) -> bool:
        """True when ``obj`` answers a run_status / run_stop that another thread wrote onto the
        in-flight port (the device replies to those from inside its RunScreen pump, before the
        reply to the original command)."""
        with self._inject_lock:
            if obj.get("cmd") == "run_status" and self._inj_status > 0 and self._inflight_cmd != "run_status":
                self._inj_status -= 1
                self._note_run_status(obj)
                return True
            if "was_active" in obj and "dropped_pending" in obj and self._inj_stop > 0 \
                    and self._inflight_cmd != "run_stop":
                self._inj_stop -= 1
                return True
        return False

    def _note_run_status(self, obj: Dict[str, Any]) -> None:
        clean = strip_result_secrets(obj)
        self._last_run_status = clean
        self._last_run_status_at = time.time()
        if isinstance(clean.get("run"), dict):
            self.state["run"] = clean["run"]
        if isinstance(clean.get("screen_lines"), list):
            self.state["screen_lines"] = clean["screen_lines"]
        self.state["pending_action"] = clean.get("pending_action")

    def _serial_exchange(self, ser: Any, payload: Dict[str, Any], timeout_ms: int,
                         keepalive: bool) -> Optional[Dict[str, Any]]:
        with self._inject_lock:
            self._inj_status = 0
            self._inj_stop = 0
        self._inflight_cmd = str(payload.get("cmd") or "")
        self._inflight_serial = ser
        try:
            self._serial_write(ser, payload)
            start = time.time()
            deadline = start + timeout_ms / 1000.0
            hard_deadline = start + RUN_MAX_S + 30.0 if keepalive else deadline
            probe_at = 0.0
            while time.time() < deadline:
                now = time.time()
                if keepalive and now > deadline - self.KEEPALIVE_LEAD_S and now - probe_at > self.KEEPALIVE_GAP_S:
                    with self._inject_lock:
                        self._inj_status += 1
                    self._serial_write(ser, {"cmd": "run_status"})
                    probe_at = now
                line = ser.readline().decode("utf-8", errors="replace").strip()
                if not (line.startswith("{") and line.endswith("}")):
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                if self._handle_device_event_line(obj):
                    continue  # unsolicited device event, not our reply
                if self._consume_injected_reply(obj):
                    if keepalive and obj.get("cmd") == "run_status":
                        run = obj.get("run") if isinstance(obj.get("run"), dict) else {}
                        if run.get("active") or obj.get("pending_action"):
                            rem = run.get("remaining_ms")
                            extra = max(4.0, float(rem) / 1000.0 + 3.0) if isinstance(rem, (int, float)) and rem > 0 else 6.0
                        else:
                            extra = 2.5  # the run just ended: its reply is on the way
                        deadline = min(hard_deadline, max(deadline, time.time() + extra))
                    continue
                # v2.9.4 (task B): every reply carries its request's cmd (and id): a line for
                # another command is a late / stale reply and is discarded, never returned.
                if not rpc_reply_matches(obj, self._inflight_cmd, _req_id_of(payload)):
                    continue
                return obj
            return None
        finally:
            self._inflight_serial = None
            self._inflight_cmd = ""

    def _public_state(self) -> Dict[str, Any]:
        """Device state for v2.9 results: no pairing PIN, no NFC working key."""
        return strip_result_secrets(copy.deepcopy(self.state))

    def request_run_stop(self) -> Dict[str, Any]:
        """Stop the device's current run or feature screen (same as BACK) and drop a queued launch.

        Never waits behind a long synchronous command: if one is in flight over USB, the stop is
        written onto that open port and the device serves it from its RunScreen pump."""
        ser = self._inflight_serial
        if ser is not None and self._inflight_cmd != "run_stop":
            with self._inject_lock:
                self._inj_stop += 1
            try:
                self._serial_write(ser, {"cmd": "run_stop"})
                return {"ok": True, "action": "run_stop",
                        "result": {"status": "ok", "injected": True, "stopping": self._inflight_cmd or ""},
                        "device": self._public_state()}
            except Exception:
                with self._inject_lock:
                    self._inj_stop = max(0, self._inj_stop - 1)
        if self._lock.acquire(timeout=2.0):
            try:
                return self._v29_safe("run_stop", {})
            finally:
                self._lock.release()
        return {"ok": False, "action": "run_stop", "reason": "link_busy",
                "error": "The device link is busy. Press BACK (or hold the wheel) on the device to stop.",
                "device": self._public_state()}

    # ---- v2.9.4 Bluetooth-mode restart: reconnect + re-pair + follow expect_seq ----
    @staticmethod
    def restart_info(resp: Any) -> Optional[Dict[str, Any]]:
        """The restart announced by a device reply ({"restarting":true, ...}), else None."""
        if not isinstance(resp, dict) or resp.get("restarting") is not True:
            return None
        mode = str(resp.get("restart_mode") or ("ble" if resp.get("restarting_for_ble") else "normal"))
        if mode not in ("ble", "normal"):
            mode = "normal"
        try:
            expect = int(resp.get("expect_seq") or 0)
        except (TypeError, ValueError):
            expect = 0
        return {"mode": mode, "expect_seq": max(0, expect), "auto_run": resp.get("auto_run") is not False,
                "eta_ms": int(resp.get("restart_eta_ms") or 12000) if str(resp.get("restart_eta_ms") or "").isdigit()
                else 12000}

    def _list_serial_ports(self) -> List[str]:
        """COM ports present right now (never opens one)."""
        ports: List[str] = []
        try:
            from serial.tools import list_ports  # type: ignore
            ports = [str(p.device) for p in list_ports.comports()]
        except Exception:
            ports = []
        if ports or os.name != "nt":
            return ports
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM")
            i = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(key, i)
                    ports.append(str(val))
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except Exception:
            pass
        return ports

    def _port_present(self, port: str) -> bool:
        return bool(port) and port in self._list_serial_ports()

    def _repair_after_restart(self) -> str:
        """Pair again the way this session was paired. USB AUTO is re-sent over the cable only;
        a Wi-Fi PIN session token died with the restart, so the GUI asks for the PIN again
        (the PIN itself is never stored here)."""
        how = getattr(self, "_paired_via", "")
        if how == "usb_auto":
            try:
                rpc = self.send_rpc({"cmd": "verify_pair_code", "code": "AUTO"}, timeout_ms=1600, serial_only=True)
            except Exception:
                rpc = None
            if isinstance(rpc, dict) and rpc.get("gui_paired"):
                self._store_session_token(rpc)
                return "usb_auto"
            return "usb_auto_failed"
        if how == "pin":
            self._clear_session_token()
            self.state["gui_paired"] = False
            return "pin_required"
        return "not_paired"

    def await_device_restart(self, info: Dict[str, Any], wait_run: bool = True, run_budget_ms: int = 0,
                             sleep: Callable[[float], None] = time.sleep,
                             clock: Callable[[], float] = time.time) -> Dict[str, Any]:
        """Wait for the device to come back after a Bluetooth-mode restart on the SAME port it used
        (never another COM port), re-pair, then (wait_run) follow run_status until
        run.last.seq >= expect_seq. Receive-only: it sends status / run_status / the USB AUTO pair."""
        mode = info.get("mode", "normal")
        want_ble = mode == "ble"
        expect = int(info.get("expect_seq") or 0)
        port = str(self.state.get("port") or ("" if self.auto_port else self.preferred_port))
        usb = port.upper().startswith("COM") or port.startswith("/dev/")
        self.state["device_restarting"] = {"mode": mode, "expect_seq": expect, "since": clock()}
        out: Dict[str, Any] = {"restarted": True, "mode": mode, "ble_mode": want_ble, "expect_seq": expect,
                               "reconnected": False, "repair": "", "seq_reached": False, "port": port}
        try:
            sleep(DEVICE_RESTART_SETTLE_S)
            t0 = clock()
            back = None
            while clock() - t0 < DEVICE_RESTART_WAIT_S:
                if usb and not self._port_present(port):
                    sleep(DEVICE_RESTART_POLL_S)
                    continue
                try:
                    r = self.send_rpc({"cmd": "status"}, timeout_ms=1500, serial_only=usb)
                except Exception:
                    r = None
                # The reply proves the restart only when the device is in the announced mode.
                if isinstance(r, dict) and r.get("status") == "ok" and bool(r.get("ble_mode")) == want_ble:
                    back = r
                    break
                sleep(DEVICE_RESTART_POLL_S)
            if back is None:
                out["error"] = "device_not_back"
                return out
            out["reconnected"] = True
            out["repair"] = self._repair_after_restart()
            if not (wait_run and info.get("auto_run", True) and expect > 0):
                return out
            deadline = clock() + max(0, int(run_budget_ms)) / 1000.0 + DEVICE_RESTART_RUN_MARGIN_S
            while clock() < deadline:
                try:
                    rs = self.send_rpc({"cmd": "run_status"}, timeout_ms=2500, serial_only=usb)
                except Exception:
                    rs = None
                if isinstance(rs, dict) and rs.get("status") == "ok" and rs.get("cmd", "run_status") == "run_status":
                    self._note_run_status(rs)
                    run = rs.get("run") if isinstance(rs.get("run"), dict) else {}
                    last = run.get("last") if isinstance(run.get("last"), dict) else {}
                    try:
                        last_seq = int(last.get("seq") or 0)
                    except (TypeError, ValueError):
                        last_seq = 0
                    if not run.get("active") and not rs.get("pending_action") and last_seq >= expect:
                        out["seq_reached"] = True
                        out["run_status"] = strip_result_secrets(rs)
                        out["last"] = strip_result_secrets(last)
                        return out
                sleep(DEVICE_RESTART_POLL_S)
            out["error"] = "seq_not_reached"
            return out
        finally:
            self.state.pop("device_restarting", None)

    def _analysis_record(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        if not analysis_id or not _ANALYSIS_ID_RE.fullmatch(str(analysis_id)):
            return None
        try:
            r = self.send_rpc({"cmd": "analysis_get", "id": str(analysis_id)}, timeout_ms=3000)
        except Exception:
            r = None
        if not isinstance(r, dict) or r.get("status") != "ok":
            return None
        rec = r.get("analysis") if isinstance(r.get("analysis"), dict) else r.get("record")
        return strip_result_secrets(rec if isinstance(rec, dict) else r)

    def poll_run_status(self) -> Dict[str, Any]:
        """Live run progress for the GUI. While a synchronous command is in flight over USB the
        poll is written onto the open port and the latest known status is returned (``cached``)."""
        restarting = self.state.get("device_restarting")
        if restarting:
            # v2.9.4: the device is restarting (Bluetooth mode): say so instead of timing out.
            cached = dict(self._last_run_status or {"status": "ok", "run": {}})
            cached.update(cached=True, device_restarting=dict(restarting))
            return {"ok": True, "action": "run_status", "result": cached, "device": self._public_state()}
        ser = self._inflight_serial
        if ser is not None and self._inflight_cmd not in ("run_status", ""):
            with self._inject_lock:
                pending = self._inj_status
                if not pending:
                    self._inj_status += 1
            if not pending:
                try:
                    self._serial_write(ser, {"cmd": "run_status"})
                except Exception:
                    with self._inject_lock:
                        self._inj_status = max(0, self._inj_status - 1)
            cached = dict(self._last_run_status or {"status": "ok", "run": {"active": True}})
            cached["cached"] = True
            cached["in_flight"] = self._inflight_cmd
            cached["age_ms"] = int((time.time() - self._last_run_status_at) * 1000) if self._last_run_status_at else None
            return {"ok": True, "action": "run_status", "result": cached, "device": self._public_state()}
        if self._lock.acquire(timeout=1.5):
            try:
                return self._v29_safe("run_status", {})
            finally:
                self._lock.release()
        cached = dict(self._last_run_status or {"status": "ok", "run": {}})
        cached["cached"] = True
        return {"ok": True, "action": "run_status", "result": cached, "device": self._public_state()}

    @staticmethod
    def _v29_int(v: Any, name: str, lo: int, hi: int) -> int:
        if isinstance(v, bool):
            raise ValueError(f"{name} must be a whole number")
        try:
            n = int(v)
        except (TypeError, ValueError):
            raise ValueError(f"{name} must be a whole number")
        if isinstance(v, float) and v != n:
            raise ValueError(f"{name} must be a whole number")
        if not lo <= n <= hi:
            raise ValueError(f"{name} must be between {lo} and {hi}")
        return n

    def _v29_payload(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        keys, _ = V29_RPC_COMMANDS[action]
        p = {k: params[k] for k in keys if k in params and params[k] is not None}
        payload: Dict[str, Any] = {"cmd": action}
        if action in ("run_start", "ui_goto"):
            menu = self._v29_int(p.get("menu"), "menu", 0, len(SUBMENU_ITEMS) - 1)
            lo = -1 if action == "ui_goto" else 0
            sub = self._v29_int(p.get("sub", lo if action == "ui_goto" else None), "sub", lo,
                                len(SUBMENU_ITEMS[menu]) - 1)
            payload.update(menu=menu, sub=sub)
            if action == "ui_goto":
                payload["run"] = bool(p.get("run", False)) if isinstance(p.get("run", False), bool) else False
        elif action == "analysis_get":
            if "id" in p:
                aid = str(p["id"])
                if not _ANALYSIS_ID_RE.fullmatch(aid):
                    raise ValueError("id must be 1-40 letters, digits or . _ : -")
                payload["id"] = aid
            elif "index" in p:
                payload["index"] = self._v29_int(p["index"], "index", 0, 63)
            else:
                raise ValueError("analysis_get needs index or id")
        elif action == "find_code":
            op = str(p.get("op") or "status").strip().lower()
            if op not in FIND_CODE_OPS:
                raise ValueError("op must be status, list, start or cancel")
            payload["op"] = op
            if op == "start":
                from axoltek.home import libdata   # local: keeps the bridge import light
                cls = str(p.get("class") or "").strip().lower()
                brand = str(p.get("brand") or "").strip()
                if cls not in libdata.CATEGORY_ORDER:
                    raise ValueError("class must be one of " + ", ".join(libdata.CATEGORY_ORDER))
                if brand and brand not in libdata.brands(cls):
                    raise ValueError("unknown brand for " + cls)
                payload.update({"class": cls, "brand": brand})
            elif op == "list" and p.get("class"):
                payload["class"] = str(p.get("class")).strip().lower()[:16]
        elif action == "universal_sweep":
            op = str(p.get("op") or "status").strip().lower()
            if op not in UNIVERSAL_SWEEP_OPS:
                raise ValueError("op must be status, list, start or cancel")
            payload["op"] = op
            if op in ("start", "list") and (op == "start" or p.get("class")):
                from axoltek.home import libdata
                cls = str(p.get("class") or "").strip().lower()
                if cls not in libdata.CATEGORY_ORDER:
                    raise ValueError("class must be one of " + ", ".join(libdata.CATEGORY_ORDER))
                payload["class"] = cls
        elif action == "climate":
            from axoltek.home import climate_ui   # local: keeps the bridge import light
            payload.update(climate_ui.validate_request(p, allow_frame=True))
        elif action in ("home_get", "home_delete", "home_set_room"):
            pid = str(p.get("id") or "")
            if not _HOME_ID_RE.fullmatch(pid):
                raise ValueError("id: lowercase letters, digits and _ only (max 32)")
            payload["id"] = pid
            if action == "home_set_room":
                room = str(p.get("room") or "")
                if room and not _HOME_ID_RE.fullmatch(room):
                    raise ValueError("room: lowercase letters, digits and _ only (max 32), or empty")
                payload["room"] = room
        elif action == "ir_teach":
            op = str(p.get("op") or "status").strip().lower()
            if op not in IR_TEACH_OPS:
                raise ValueError("op must be status, start or cancel")
            payload["op"] = op
            if op == "start":
                cls = str(p.get("device_class") or "consumer").strip().lower()
                if cls not in IR_TEACH_DEVICE_CLASSES:
                    raise ValueError("device_class must be one of " + ", ".join(IR_TEACH_DEVICE_CLASSES))
                payload["device_class"] = cls
        elif action == "privacy_mode":
            for k in ("on", "fixed_clock"):
                if k in p:
                    if not isinstance(p[k], bool):
                        raise ValueError(f"{k} must be true or false")
                    payload[k] = p[k]
            if "on" not in payload:
                raise ValueError("privacy_mode needs on: true or false")
        elif action == "set_time":
            payload["epoch"] = int(time.time())          # never a caller-supplied time
        elif action == "tx_region_set":
            region = str(p.get("region") or "").strip().upper()
            if region not in TX_REGIONS:
                raise ValueError("region must be one of " + ", ".join(TX_REGIONS))
            if str(p.get("confirm") or "") != region:
                raise ValueError("type the new region name exactly to confirm")
            payload.update(region=region, confirm=region)
        elif action == "homefs_format":
            if str(p.get("confirm") or "") != HOMEFS_FORMAT_WORDS:
                raise ValueError("type FORMAT HOMEFS to confirm")
            payload["confirm"] = HOMEFS_FORMAT_WORDS
        elif action == "subghz_classify":
            if "presses" in p:
                payload["presses"] = self._v29_int(p["presses"], "presses", 2, 3)
            if "freq" in p:
                try:
                    f = float(p["freq"])
                except (TypeError, ValueError):
                    raise ValueError("freq must be a number in MHz")
                if not any(lo <= f <= hi for lo, hi in SUBGHZ_RX_BANDS_MHZ):
                    raise ValueError("freq must be inside 300-348, 387-464 or 779-928 MHz")
                payload["freq"] = round(f, 3)
        return payload

    def _home_install(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """v2.9.6 A1 (IR05): validated profile -> chunked home_put over USB serial. Upload only."""
        from axoltek.home import schema, upload
        prof = params.get("profile")
        errs = schema.validate_profile(prof)
        if errs:
            raise ValueError("profile is not valid: " + "; ".join(errs[:3]))

        def send(payload):
            return self.send_rpc(payload, timeout_ms=4000, serial_only=True)

        reply = upload.install(send, prof)
        status = str((reply or {}).get("status", "no_reply"))
        if status != "ok":
            raise DeviceRejected("Device refused the profile upload: " + str(reply.get("reason") or status), status)
        return {"ok": True, "action": "home_install", "result": {"installed": reply.get("installed")},
                "device": self._public_state()}

    def install_pack(self, container: bytes, delta: bool = True) -> Dict[str, Any]:
        """v2.9.9 R2 (U0): verified .axopack -> pack_install over USB serial (storage only, never transmits).
        The pack is checked here against the published release key before anything is sent;
        the device checks the signature and every shard hash again and swaps atomically."""
        from axoltek.home import pack as hpack
        p = hpack.read_container(container, hpack.release_key(), require_sig=True)

        def send(payload):
            return self.send_rpc(payload, timeout_ms=8000, serial_only=True)

        installed = None
        if delta:
            lst = send({"cmd": "pack_list"}) or {}
            for row in lst.get("packs", []) if isinstance(lst, dict) else []:
                if row.get("name") == p["manifest"]["name"] and row.get("key_id") == p["manifest"]["key_id"]:
                    installed = row.get("shards") or None
        reply = hpack.install(send, p, installed)
        status = str((reply or {}).get("status", "no_reply"))
        if status != "ok":
            raise DeviceRejected("Device refused the library pack: " + status, status)
        return {"ok": True, "action": "pack_install", "result": {"installed": reply.get("installed"),
                                                                 "version": reply.get("version")}}

    def _v29_rpc(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run one v2.9 RPC. Starting, navigating and screen reads go over USB serial only."""
        payload = self._v29_payload(action, params or {})
        _, timeout_ms = V29_RPC_COMMANDS[action]
        serial_only = action in V29_SERIAL_ONLY_ACTIONS
        response = self.send_rpc(payload, timeout_ms=timeout_ms, serial_only=serial_only,
                                 keepalive=action in RUN_SCREEN_SYNC_COMMANDS)
        if not isinstance(response, dict):
            if serial_only:
                try:
                    usb_present = self.transport_mode != "wifi_ap" and bool(self.detect_port())
                except Exception:
                    usb_present = False
                raise DeviceRejected("Device did not respond over USB serial (this command is never sent over "
                                     "the Wi-Fi hotspot). Connect the device by USB cable.",
                                     "no_response" if usb_present else "serial_only")
            raise DeviceRejected("Device did not respond. Check the USB or Wi-Fi connection.", "no_response")
        status = str(response.get("status", "invalid_response"))
        if status != "ok" and not (action in V29_PENDING_OK_ACTIONS and status == "pending_physical_confirm"):
            detail = response.get("error") or response.get("run_kind") or response.get("busy_cmd") or status
            reason = status if status not in ("error",) else str(response.get("error") or status)
            raise DeviceRejected(f"Device rejected {action}: {detail}", reason)
        result = strip_result_secrets(response)
        if action in ("run_status", "run_stop"):
            if action == "run_status":
                self._note_run_status(response)
        info = self.restart_info(response)
        if info:
            # v2.9.4: reconnect across the Bluetooth-mode restart. run_start / ui_goto return once
            # the device is back (the GUI follows run_status); selftest waits for its run.
            restart = self.await_device_restart(info, wait_run=(action == "selftest"), run_budget_ms=30000)
            result["restart"] = restart
            if not restart.get("reconnected"):
                raise DeviceRejected("The device did not come back after restarting into "
                                     + ("Bluetooth" if info["mode"] == "ble" else "normal")
                                     + " mode. Check the USB cable, then try again.", "restart_timeout")
            if action == "selftest" and isinstance(restart.get("last"), dict):
                rec = self._analysis_record(str(restart["last"].get("analysis_id") or ""))
                if rec:
                    result["record"] = rec
                result["outcome"] = restart["last"].get("outcome")
        return {"ok": True, "action": action, "result": result, "device": self._public_state()}

    def _v29_safe(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        try:
            return self._v29_rpc(action, params)
        except (RuntimeError, ValueError, TypeError) as exc:
            out = {"ok": False, "action": action, "error": str(exc), "device": self._public_state()}
            if getattr(exc, "reason", ""):
                out["reason"] = exc.reason  # type: ignore[attr-defined]
            elif isinstance(exc, ValueError):
                out["reason"] = "invalid_input"
            return out

    def capture_screen(self, chunk_rows: int = 8, retries: int = 3) -> Dict[str, Any]:
        """Read the device framebuffer (USB serial only) and return it as PNG bytes.

        Uses screen_capture begin / chunk / end; every chunk and the whole frame are CRC32-checked.
        Refused by the device while a PIN, password, API key or hotspot passphrase is on screen."""
        import base64
        import zlib
        with self._lock:
            begin = self.send_rpc({"cmd": "screen_capture", "op": "begin"}, timeout_ms=8000, serial_only=True)
            # v2.9.3 review: privacy just switched on while a run / feature screen still shows unmasked
            # text: the device refuses until that screen redrew. Retry once after its hint.
            if isinstance(begin, dict) and begin.get("error") == "privacy_redraw_pending":
                time.sleep(min(3000, int(begin.get("retry_after_ms", 1200) or 1200)) / 1000.0)
                begin = self.send_rpc({"cmd": "screen_capture", "op": "begin"}, timeout_ms=8000, serial_only=True)
            if not isinstance(begin, dict):
                raise DeviceRejected("Device did not respond over USB serial.", "no_response")
            if begin.get("status") != "ok":
                raise DeviceRejected("Screen capture refused: " + str(begin.get("error") or begin.get("status")),
                                     str(begin.get("error") or begin.get("status")))
            try:
                w, h = int(begin.get("w", 0)), int(begin.get("h", 0))
                if not (0 < w <= 1024 and 0 < h <= 1024):
                    raise DeviceRejected("Screen capture returned an invalid size.", "bad_size")
                rows_max = max(1, min(int(begin.get("chunk_rows_max", chunk_rows) or chunk_rows), chunk_rows, 8))
                frame = bytearray()
                y = 0
                while y < h:
                    rows = min(rows_max, h - y)
                    data = None
                    for _ in range(max(1, retries)):
                        rep = self.send_rpc({"cmd": "screen_capture", "op": "chunk", "y": y, "rows": rows},
                                            timeout_ms=4000, serial_only=True)
                        if not isinstance(rep, dict) or rep.get("status") != "ok":
                            continue
                        try:
                            blob = base64.b64decode(str(rep.get("data", "")), validate=True)
                        except Exception:
                            continue
                        got_rows = int(rep.get("rows", rows))
                        if len(blob) != got_rows * w * 2 or f"{zlib.crc32(blob) & 0xFFFFFFFF:08x}" != str(rep.get("crc32", "")).lower():
                            continue
                        data, rows = blob, got_rows
                        break
                    if data is None:
                        raise DeviceRejected(f"Screen capture chunk at row {y} failed its checks.", "chunk_failed")
                    frame += data
                    y += rows
                want = str(begin.get("crc32", "")).lower()
                if want and f"{zlib.crc32(bytes(frame)) & 0xFFFFFFFF:08x}" != want:
                    raise DeviceRejected("Screen capture frame CRC mismatch.", "crc_mismatch")
            finally:
                self.send_rpc({"cmd": "screen_capture", "op": "end"}, timeout_ms=3000, serial_only=True)
            # v2.9.1: "source" is "shadow" (PSRAM shadow framebuffer) or "panel" (MISO readback).
            return {"ok": True, "w": w, "h": h, "uniform": bool(begin.get("uniform", False)),
                    "source": begin.get("source"), "rotation": begin.get("rotation"),
                    "privacy_mode": begin.get("privacy_mode") is True,
                    "png": rgb565be_to_png(bytes(frame), w, h)}

    # ---- v2.8.1 HTTP /rpc session token (memory only) ----
    def _session_token_for(self, url: str) -> Optional[str]:
        if self._wifi_session_token and self._wifi_token_url == url.rstrip("/"):
            return self._wifi_session_token
        return None

    def _clear_session_token(self) -> None:
        self._wifi_session_token = None
        self._wifi_token_url = ""

    def _store_session_token(self, resp: Any) -> None:
        """Take the device-issued token out of a pairing reply and keep it in memory."""
        if not isinstance(resp, dict):
            return
        token = resp.pop("session_token", None)
        resp.pop("session_ttl_s", None)
        if isinstance(token, str) and _SESSION_TOKEN_RE.fullmatch(token):
            self._wifi_session_token = token
            self._wifi_token_url = self.wifi_pair_url.rstrip("/")

    @staticmethod
    def _parse_http_error_body(http_err: Any) -> Optional[Dict[str, Any]]:
        try:
            body = json.loads(http_err.read().decode("utf-8"))
        except Exception:
            return None
        return body if isinstance(body, dict) else None

    def _merge_status_fields(self, resp: Dict[str, Any]) -> None:
        """Merge whitelisted telemetry fields from a device status reply into the
        cached state. Extracted so it can be unit-tested without real hardware."""
        if isinstance(resp, dict):
                for k in (
                    "version",
                    "mascot_mood",
                    "saved_captures",
                    "subghz_saved",
                    "ir_saved",
                    "nfc_key_audit_done",
                    # v2.9.1: the key label is never merged (older firmware put key
                    # bytes in it); the device now sends the verdict bool + state.
                    "nfc_default_key_found",
                    "nfc_key_audit",
                    "ble_tracker_type",
                    "rotation",
                    "battery_pct",
                    "battery_mv",
                    "battery_current_ma",
                    "battery_charging",
                    "battery_plugged",
                    "clock",
                    "time_synced",
                    "timezone",
                    "timezone_posix",
                    "llm_provider",
                    "radio_playing",
                    "radio_station",
                    "radio_nowplaying",
                    "radio_volume",
                    "timer_sec",
                    "pair_code",
                    "gui_paired",
                    "wifi_sta_connected",
                    "wifi_sta_ssid",
                    "wifi_sta_ip",
                    "ollama_host",
                    "llm_key_set",
                    "bt_audio_device",
                    "brightness_mode",
                    "selected_menu",
                    "submenu_open",
                    "submenu_idx",
                    "ui_mode",
                    "result_title",
                    "screen_lines",
                    "field_checkpoints",
                    "menu_title",
                    "cc1101_ready",
                    "cc1101_freq_mhz",
                    "subghz_rssi_dbm",
                    "nrf24_ready",
                    "pn532_ready",
                    "ambient_db_spl",
                    "voice_detected",
                    "fox_hunt_active",
                    "evil_portal_active",
                    "offline_pair_ap",
                    "probe_requests",
                    "eapol_frames",
                    "deauth_frames",
                    "saved_remote_count",
                    "saved_nfc_count",
                    "portal_template",
                    "portal_views",
                    "portal_acks",
                    "portal_ssid",
                    "net_tools",
                    "canary",
                    "voice_spectrum",
                    "usb_tools_build",
                ):
                    if k in resp:
                        self.state[k] = resp[k]
                # v2.9 status: run{...} (RunScreen), a queued launch, a pending voice confirmation.
                if isinstance(resp.get("run"), dict):
                    self.state["run"] = strip_result_secrets(resp["run"])
                    self.state["pending_action"] = resp.get("pending_action") if isinstance(
                        resp.get("pending_action"), dict) else None
                    self.state["voice_confirm_pending"] = bool(resp.get("voice_confirm_pending", False))
                if "nfc_uid" in resp:
                    self.state["last_nfc"]["uid_hex"] = resp["nfc_uid"]
                    self.state["last_nfc"]["card_type"] = resp.get("nfc_type", self.state["last_nfc"]["card_type"])
                    self.state["last_nfc"]["cloneable_risk"] = bool(resp.get("nfc_cloneable", False))
                if "ble_devices" in resp:
                    self.state["last_ble"]["total_devices"] = int(resp["ble_devices"])
                    self.state["last_ble"]["tracker_count"] = int(resp.get("ble_trackers", 0))

    # ------------------------------------------------------------------
    # v2.8 device events (firmware -> platform contract v1)
    # ------------------------------------------------------------------
    def add_event_listener(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Register a callback for every {"evt":...} line seen on the serial link
        (e.g. ``lambda e: forward_device_event(e, sink_url, key_hex)``)."""
        if callable(callback) and callback not in self._event_listeners:
            self._event_listeners.append(callback)

    def remove_event_listener(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        if callback in self._event_listeners:
            self._event_listeners.remove(callback)

    def _record_device_event(self, evt: Dict[str, Any]) -> None:
        self.device_events.append(dict(evt))
        for cb in list(self._event_listeners):
            try:
                cb(dict(evt))
            except Exception:
                pass  # a faulty listener must never break the RPC path

    def _handle_device_event_line(self, obj: Any) -> bool:
        evt = extract_device_event(obj)
        if evt is None:
            return False
        self._record_device_event(evt)
        return True

    def drain_device_events(self) -> List[Dict[str, Any]]:
        """Return and clear the buffered serial device events (oldest first)."""
        with self._lock:
            out = list(self.device_events)
            self.device_events.clear()
            return out

    def _drain_buffered_events(self, ser: Any) -> int:
        """Parse device events out of whatever is already in the serial input buffer,
        then discard the rest (stale replies). Returns the number of events kept."""
        kept = 0
        try:
            waiting = int(getattr(ser, "in_waiting", 0) or 0)
            data = ser.read(min(waiting, 65536)) if waiting > 0 else b""
        except Exception:
            data = b""
        for raw in data.decode("utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not (line.startswith("{") and line.endswith("}")):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if self._handle_device_event_line(obj):
                kept += 1
        try:
            ser.reset_input_buffer()
        except Exception:
            pass
        return kept

    # Background event pump: the firmware prints each {"evt":...} line once, so the USB
    # port has to be read between RPCs too for a registered forwarder to see every event.
    def start_event_pump(self, window_ms: int = 1000, gap_s: float = 0.15) -> bool:
        """Start (once) a daemon thread that listens for device events while at least one
        event listener is registered. It releases the bridge lock between short listen
        windows so RPCs are never blocked for longer than ``window_ms``. USB only."""
        th = getattr(self, "_event_pump_thread", None)
        if th is not None and th.is_alive():
            return False
        self._event_pump_stop = threading.Event()
        stop = self._event_pump_stop

        def _run() -> None:
            while not stop.is_set():
                if not self._event_listeners or self.transport_mode == "wifi_ap":
                    stop.wait(1.0)
                    continue
                started = time.time()
                try:
                    self.poll_device_events(window_ms)
                except Exception:
                    pass
                if (time.time() - started) * 1000.0 < window_ms * 0.5:
                    stop.wait(2.0)  # no port / port busy / no pyserial: back off
                else:
                    stop.wait(gap_s)  # lets queued RPC threads take the lock

        self._event_pump_thread = threading.Thread(target=_run, name="axoltek-event-pump", daemon=True)
        self._event_pump_thread.start()
        return True

    def stop_event_pump(self) -> None:
        ev = getattr(self, "_event_pump_stop", None)
        if ev is not None:
            ev.set()

    def poll_device_events(self, duration_ms: int = 1500) -> List[Dict[str, Any]]:
        """Listen on the USB serial link for unsolicited {"evt":...} lines for up to
        ``duration_ms`` without sending a command. Returns the events seen (they are
        also buffered and passed to listeners). Requires pyserial; USB only."""
        events: List[Dict[str, Any]] = []
        with self._lock:
            port = self.detect_port() if self.transport_mode != "wifi_ap" else None
            if not port:
                return events
            try:
                import serial  # type: ignore
                with self._open_serial(serial, port, 0.2) as ser:
                    deadline = time.time() + max(0, int(duration_ms)) / 1000.0
                    while time.time() < deadline:
                        line = ser.readline().decode("utf-8", errors="replace").strip()
                        if not (line.startswith("{") and line.endswith("}")):
                            continue
                        try:
                            obj = json.loads(line)
                        except Exception:
                            continue
                        evt = extract_device_event(obj)
                        if evt is not None:
                            self._record_device_event(evt)
                            events.append(evt)
            except Exception:
                pass
        return events

    def _module_rpc(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        keys, timeout_ms = MODULE_RPC_COMMANDS[action]
        payload: Dict[str, Any] = {"cmd": action}
        for k in keys:
            if k in params and params[k] is not None:
                payload[k] = params[k]
        if action == "set_alert_sink" and not payload.get("clear"):
            if not str(payload.get("url", "")).startswith(("http://", "https://")):
                raise ValueError("set_alert_sink needs an http(s) url")
            if not _HEX64.fullmatch(str(payload.get("key_hex", ""))):
                raise ValueError("set_alert_sink needs key_hex of 64 hex characters")
        if action in ("wg_connect", "net_diag", "spectrum_sweep", "voice_wake", "travel_router"):
            timeout_ms = int(params.get("timeout_ms", timeout_ms))
        if action in SECRET_SERIAL_ONLY_ACTIONS:
            response = self.send_rpc(payload, timeout_ms=timeout_ms, serial_only=True)
            if not isinstance(response, dict):
                raise DeviceRejected("Device did not respond over USB serial (secrets are never sent over Wi-Fi). "
                                     "Connect the device by USB cable.", "no_response")
        elif module_rpc_is_serial_only(action, payload):
            response = self.send_rpc(payload, timeout_ms=timeout_ms, serial_only=True)
            if not isinstance(response, dict):
                try:
                    usb_present = self.transport_mode != "wifi_ap" and bool(self.detect_port())
                except Exception:
                    usb_present = False
                raise DeviceRejected("Device did not respond over USB serial (changes are never sent over the "
                                     "open Wi-Fi pairing hotspot). Connect the device by USB cable.",
                                     "no_response" if usb_present else "serial_only")
        else:
            response = self.send_rpc(payload, timeout_ms=timeout_ms)
        if not isinstance(response, dict):
            raise DeviceRejected("Device did not respond. Check the USB or Wi-Fi connection.", "no_response")
        status = str(response.get("status", "invalid_response"))
        if status not in _MODULE_OK_STATUSES:
            detail = response.get("error") or response.get("reason") or status
            reason = status if status in ("busy", "unsupported") else str(detail)
            raise DeviceRejected(f"Device rejected {action}: {detail}", reason)
        result = {k: v for k, v in response.items() if k not in _SECRET_PARAM_KEYS}
        return {"ok": True, "action": action, "result": result, "device": copy.deepcopy(self.state)}

    def get_status(self) -> Dict[str, Any]:
        """Query live status from hardware (or cached status if busy)."""
        rpc = self.send_rpc({"cmd": "status"}, timeout_ms=1200)
        return {
            "ok": True,
            "device": dict(self.state),
            "menus": MENU_LABELS,
            "submenus": SUBMENU_ITEMS,
            "live_rpc": rpc is not None,
        }

    def scan_wifi_airspace(self, rescan: bool = True) -> List[Dict[str, Any]]:
        """Combine Axoltek 2.4GHz Wi-Fi Recon with host 5GHz/6GHz adapter telemetry.

        v2.9.3 (timing audit P1-3): the device scan runs 3 passes on the RunScreen (keepalive
        reply window, never a silent 3.5 s timeout); ``rescan=False`` reads the last device result
        with ``wifi_list`` (no rescan). ``self.last_device_scan`` says ok / timeout / busy / error.
        Device rows are keyed by BSSID so hidden / duplicate SSIDs are not merged."""
        networks: Dict[str, Dict[str, Any]] = {}
        device_ssids: set = set()

        # 1. Query on-device 2.4GHz scanner if connected
        if rescan:
            dev_resp = self.send_rpc({"cmd": "wifi_scan", "passes": WIFI_SCAN_PASSES},
                                     timeout_ms=WIFI_SCAN_TIMEOUT_MS, keepalive=True)
        else:
            dev_resp = self.send_rpc({"cmd": "wifi_list"}, timeout_ms=2500)
        self.last_device_outcome = (str(dev_resp.get("outcome")) if isinstance(dev_resp, dict)
                                    and isinstance(dev_resp.get("outcome"), str) else None)
        if not isinstance(dev_resp, dict):
            self.last_device_scan = "timeout"
        elif dev_resp.get("status") == "busy":
            self.last_device_scan = "busy"
        elif dev_resp.get("status") != "ok":
            self.last_device_scan = "error"
        else:
            self.last_device_scan = "ok"
        if isinstance(dev_resp, dict) and isinstance(dev_resp.get("networks"), list):
            for net in dev_resp["networks"]:
                ssid = str(net.get("ssid") or "<Hidden SSID>").strip()
                rssi = int(net.get("rssi", -75))
                sig_pct = max(5, min(100, 2 * (rssi + 100)))
                auth_str = str(net.get("auth", "WPA2-AES"))
                key = str(net.get("bssid") or "") or ("ssid:" + ssid)
                device_ssids.add(ssid)
                networks[key] = {
                    "ssid": ssid,
                    "auth": auth_str,
                    "enc": "CCMP" if "AES" in auth_str or "WPA3" in auth_str else auth_str,
                    "source": "Axoltek T-Embed (2.4GHz)",
                    "severity": str(net.get("severity", "")),
                    "risk_score": int(net.get("risk_score", 0) or 0),
                    "weakness": str(net.get("weakness", "")),
                    "patch": str(net.get("patch", "")),
                    "bssids": [
                        {
                            "bssid": str(net.get("bssid", "00:00:00:00:00:00")),
                            "signal": sig_pct,
                            "rssi_dbm": rssi,
                            "channel": int(net.get("channel", 6)),
                            "band": "2.4 GHz",
                            "bleed_risk": bool(rssi > -65),
                        }
                    ],
                }

        # 2. Query Windows host adapter (captures 5GHz / 6GHz + 2.4GHz BSSID details)
        try:
            res = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            current: Optional[Dict[str, Any]] = None
            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                m_ssid = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
                if m_ssid:
                    if current and current["ssid"] and current["ssid"] not in device_ssids:
                        networks.setdefault(current["ssid"], current)
                    ssid_val = m_ssid.group(1).strip() or "<Hidden SSID>"
                    current = {
                        "ssid": ssid_val,
                        "auth": "WPA2-Personal",
                        "enc": "CCMP",
                        "source": "Axoltek + Host Dual-Band",
                        "bssids": [],
                    }
                    continue
                if not current:
                    continue
                m_auth = re.match(r"^Authentication\s*:\s*(.*)$", line)
                if m_auth:
                    current["auth"] = m_auth.group(1).strip()
                    continue
                m_enc = re.match(r"^Encryption\s*:\s*(.*)$", line)
                if m_enc:
                    current["enc"] = m_enc.group(1).strip()
                    continue
                m_bssid = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line)
                if m_bssid:
                    current["bssids"].append(
                        {
                            "bssid": m_bssid.group(1),
                            "signal": 50,
                            "rssi_dbm": -75,
                            "channel": 1,
                            "band": "2.4/5 GHz",
                            "bleed_risk": False,
                        }
                    )
                    continue
                if current["bssids"]:
                    b_last = current["bssids"][-1]
                    m_sig = re.match(r"^Signal\s*:\s*(\d+)%", line)
                    if m_sig:
                        pct = int(m_sig.group(1))
                        b_last["signal"] = pct
                        b_last["rssi_dbm"] = int((pct / 2.0) - 100)
                        b_last["bleed_risk"] = b_last["rssi_dbm"] > -65
                    m_ch = re.match(r"^Channel\s*:\s*(\d+)", line)
                    if m_ch:
                        b_last["channel"] = int(m_ch.group(1))
                    m_band = re.match(r"^Band\s*:\s*(.*)$", line)
                    if m_band:
                        b_last["band"] = m_band.group(1).strip()
            if current and current["ssid"] and current["ssid"] not in device_ssids:
                networks.setdefault(current["ssid"], current)
        except Exception:
            pass

        net_list = list(networks.values())
        for net in net_list:
            if not net.get("severity") or not net.get("weakness"):
                b0 = (net.get("bssids") or [{}])[0]
                rssi_v = int(b0.get("rssi_dbm", -75))
                sev, rscore, weak, patch = self._grade_ap_posture(
                    str(net.get("ssid", "")),
                    str(net.get("auth", "")),
                    str(net.get("enc", "")),
                    rssi_v,
                )
                net["severity"] = sev
                net["risk_score"] = rscore
                net["weakness"] = weak
                net["patch"] = patch

        net_list.sort(
            key=lambda n: (
                int(n.get("risk_score", 0)),
                int(((n.get("bssids") or [{}])[0]).get("rssi_dbm", -99)),
            ),
            reverse=True,
        )
        self.cached_networks = net_list
        return copy.deepcopy(self.cached_networks)

    @staticmethod
    def _grade_ap_posture(ssid: str, auth: str, enc: str, rssi: int):
        auth_u = auth.upper()
        enc_u = enc.upper()
        if "OPEN" in auth_u or "NONE" in enc_u:
            return "CRIT", 95, "OPEN Cleartext (No Encryption)", "Enable WPA2-AES or WPA3-SAE"
        if "WEP" in auth_u or "WEP" in enc_u or ("WPA-" in auth_u and "WPA2" not in auth_u):
            return "CRIT", 90, f"Broken {auth} Cipher", "Upgrade AP to WPA2-AES / WPA3"
        if ("WPA2" in auth_u and "WPA3" not in auth_u and rssi > -58):
            return "HIGH", 78, f"WPA2-Only + High Bleed ({rssi}dBm)", "Enable WPA3-SAE/PMF + Cut TX"
        if ssid == "<Hidden SSID>":
            return "MED", 65, "Hidden SSID (Client Probe Leak)", "Broadcast SSID + Use WPA3-SAE"
        if ("WPA2" in auth_u and "WPA3" not in auth_u) or "TKIP" in enc_u:
            return "MED", 55, "WPA2-Only (PMKID/Deauth Risk)", "Enable WPA2/WPA3 + 802.11w PMF"
        if rssi > -52:
            return "LOW", 30, f"Perimeter Bleed ({rssi}dBm)", "Lower 2.4GHz TX Power to 12dBm"
        return "PASS", 10, f"Hardened ({auth})", "Keep WPA3 + 802.11w PMF Active"

    def _saved_remote_entry(self, slot: int) -> Optional[Dict[str, Any]]:
        """v2.9.5: the saved_vault_list entry for ``slot`` (None when the list is unavailable)."""
        try:
            rpc = self.send_rpc({"cmd": "saved_vault_list"}, timeout_ms=2500)
        except Exception:
            return None
        if not isinstance(rpc, dict) or rpc.get("status") != "ok":
            return None
        for entry in rpc.get("remotes") or []:
            if isinstance(entry, dict) and entry.get("slot") == slot:
                return entry
        return None

    def _checked_rpc(self, payload, timeout_ms=2400, serial_only=False, keepalive=False, secret=False):
        # secret=True: the payload carries a password / API key -> USB serial ONLY (P3 security).
        if secret:
            serial_only = True
        if serial_only and keepalive:
            response = self.send_rpc(payload, timeout_ms=timeout_ms, serial_only=True, keepalive=keepalive)
        elif serial_only:
            response = self.send_rpc(payload, timeout_ms=timeout_ms, serial_only=True)
        elif keepalive:
            response = self.send_rpc(payload, timeout_ms=timeout_ms, keepalive=True)
        else:
            response = self.send_rpc(payload, timeout_ms=timeout_ms)
        if not isinstance(response, dict) and secret:
            raise DeviceRejected("Device did not respond over USB serial (secrets are never sent over Wi-Fi). "
                                 "Connect the device by USB cable.", "serial_only")
        if not isinstance(response, dict):
            raise DeviceRejected("Device did not respond. Check the USB or Wi-Fi connection.", "no_response")
        status = response.get("status")
        if status == "auth_required":
            raise DeviceRejected("Device rejected command: auth_required (pair over Wi-Fi with the 6-digit PIN "
                                 "shown on the device first).", "auth_required")
        if status == "locked_out":
            raise DeviceRejected("Device rejected command: locked_out (too many wrong PINs; retry in "
                                 f"{int(response.get('retry_after_s', 30) or 30)} s).", "locked_out")
        if status == "tx_blocked":
            # v2.9 (R5): the on-device transmit gate refused (region / band / radio missing).
            raise DeviceRejected("Device blocked the transmission: " + str(response.get("reason") or "blocked"),
                                 "tx_blocked")
        if status == "busy":
            raise DeviceRejected("Device rejected command: busy (a run or feature screen is open on the device; "
                                 "stop it first)", "busy")
        if response.get("status") not in ("ok", "paired"):
            raise DeviceRejected("Device rejected command: " + str(response.get("status", "invalid_response")),
                                 str(response.get("status", "invalid_response")))
        return response

    def _ensure_run_specs(self) -> Dict[str, Any]:
        """v2.9.3 (timing audit 1b): run_specs once per session (and again after a firmware
        change). Returns {"rpc_defaults": {...}, "menus": [...], "source": "device"|"fallback"}."""
        ver = self.state.get("version")
        if self._run_specs is not None and self._run_specs_version == ver:
            return self._run_specs
        specs: Dict[str, Any] = {"rpc_defaults": dict(RUN_SPEC_FALLBACK_MS), "menus": [], "source": "fallback"}
        try:
            resp = self.send_rpc({"cmd": "run_specs"}, timeout_ms=3000)
        except Exception:
            resp = None
        if isinstance(resp, dict) and resp.get("status") == "ok":
            menus = resp.get("menus") if isinstance(resp.get("menus"), list) else []
            specs["menus"] = menus
            rd = resp.get("rpc_defaults") if isinstance(resp.get("rpc_defaults"), dict) else {}
            for k, v in rd.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
                    specs["rpc_defaults"][str(k)] = int(v)
            specs["source"] = "device" if rd else "device_menus"
            # Older firmware without rpc_defaults: derive from the menu table where possible.
            if not rd and menus:
                for action, (m, sb) in (("wifi_promisc", (0, 1)), ("subghz_scan", (1, 2)), ("nfc_scan", (2, 0)),
                                        ("ble_scan", (3, 0)), ("nrf24_sweep", (3, 2)), ("ir_rx", (4, 0))):
                    try:
                        d = int(menus[m][sb].get("default_ms") or 0)
                    except (IndexError, KeyError, TypeError, ValueError, AttributeError):
                        d = 0
                    if d > 0:
                        specs["rpc_defaults"][action] = d
            self._run_specs = specs
            self._run_specs_version = self.state.get("version")
            return specs
        # Not cached: the next call asks the device again.
        return specs

    def _spec_default_ms(self, action: str) -> int:
        return int(self._ensure_run_specs()["rpc_defaults"].get(action) or RUN_SPEC_FALLBACK_MS.get(action, 15000))

    def _run_duration(self, params: Dict[str, Any], action: str) -> int:
        """duration_ms for a v2.9 RunScreen command: the device's RUN_SPECS default when omitted
        (fetched via run_specs, never a legacy short window), else clamped to the firmware's
        300 - 600000 ms window."""
        if params.get("duration_ms") in (None, ""):
            return self._spec_default_ms(action)
        try:
            dur = int(params.get("duration_ms"))
        except (TypeError, ValueError):
            raise ValueError("duration_ms must be a whole number of milliseconds")
        return max(RUN_MIN_MS, min(int(RUN_MAX_S * 1000), dur))

    def _run_payload(self, cmd: str, params: Dict[str, Any], **extra: Any) -> "tuple[Dict[str, Any], int]":
        """Payload + reply window: duration_ms is only sent when the caller chose one, so the
        firmware applies its own RUN_SPECS default (single source of truth)."""
        payload: Dict[str, Any] = {"cmd": cmd}
        payload.update(extra)
        dur = self._run_duration(params, cmd)
        if params.get("duration_ms") not in (None, ""):
            payload["duration_ms"] = dur
        return payload, dur

    @staticmethod
    def _result_outcome(out: Any) -> Optional[str]:
        """The device outcome inside a bridge result (top level or one nested result dict)."""
        if not isinstance(out, dict):
            return None
        if isinstance(out.get("outcome"), str):
            return out["outcome"]
        for v in out.values():
            if isinstance(v, dict) and isinstance(v.get("outcome"), str) and v is not out.get("device"):
                return v["outcome"]
        return None

    @staticmethod
    def _result_fault(out: Any) -> str:
        if not isinstance(out, dict):
            return ""
        for v in [out] + [x for x in out.values() if isinstance(x, dict)]:
            if isinstance(v.get("fault"), str) and v.get("fault"):
                return v["fault"][:120]
        return ""

    def _account_check(self, act: str, out: Dict[str, Any]) -> None:
        """v2.9.3 (timing audit 1d): only DONE / NOTHING FOUND (or a firmware that reports no
        outcome) marks a check assessed; ERROR / STOPPED is recorded as faulted, so the report
        says "not evaluated (radio fault)" instead of an unearned AIRSPACE-VERIFIED 10/10."""
        outcome = (self._result_outcome(out) or "").upper()
        if outcome in FAULTED_OUTCOMES:
            self.faulted_checks[act] = {"outcome": outcome, "reason": self._result_fault(out) or outcome.lower(),
                                        "at": time.time()}
            return
        if outcome and outcome not in ASSESSED_OUTCOMES:
            return
        self.assessed_checks.add(act)
        self.faulted_checks.pop(act, None)

    def _run_rpc(self, payload: Dict[str, Any], duration_ms: int) -> Dict[str, Any]:
        """A synchronous v2.9 RunScreen command: reply window = run + margin, kept open while the
        device still reports the run as active (keepalive)."""
        return self._checked_rpc(payload, timeout_ms=duration_ms + 3000, keepalive=True)

    @staticmethod
    def _outcome_fields(rpc: Dict[str, Any], *extra: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if "outcome" in rpc:
            out["outcome"] = str(rpc.get("outcome"))
        for k in ("fault",) + tuple(extra):
            if k in rpc:
                out[k] = rpc[k]
        return out

    def execute_command(self, action: str, params=None):
        act0 = str(action or "").lower().strip()
        # v2.9: Stop and progress polls must never queue behind a long synchronous run.
        if act0 == "run_stop":
            return self.request_run_stop()
        if act0 == "run_status":
            return self.poll_run_status()
        # Serialize an entire interaction, including cache updates and rollback.
        with self._lock:
            before = copy.deepcopy(self.state)
            try:
                out = self._execute_command(action, params)
                act = str(action).lower().strip()
                if isinstance(out, dict) and out.get("ok") and act in ASSESSMENT_ACTIONS:
                    self._account_check(act, out)
                return out
            except (RuntimeError, ValueError, TypeError) as exc:
                connected = self.state.get("connected", False)
                screen = {k: self.state[k] for k in ("screen_lines", "result_title", "ui_mode") if k in self.state}
                self.state = before
                self.state.update(screen)
                self.state["connected"] = connected
                if action == "pair_device":
                    self.state["gui_paired"] = False
                fail = {"ok": False, "action": action, "error": str(exc), "device": copy.deepcopy(self.state)}
                reason = getattr(exc, "reason", "")
                if reason:
                    fail["reason"] = reason
                return fail

    def _execute_command(self, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a hardware command on the Axoltek device and return structured telemetry."""
        params = params or {}
        action = action.lower().strip()

        if action == "pair_device":
            mode = str(params.get("mode", "auto")).lower().strip()
            if mode in ("auto", "usb", "wifi_ap"):
                self.transport_mode = mode
            url = str(params.get("wifi_url") or params.get("url") or "").strip()
            if url:
                if not url.startswith("http"):
                    url = "http://" + url
                self.wifi_pair_url = url.rstrip("/")
            pin = str(params.get("pin", "")).replace("-", "").strip()
            # A new pairing always replaces the previous Wi-Fi session token.
            self._clear_session_token()
            self._run_specs = None          # v2.9.3: a new session reads run_specs again
            if pin:
                rpc = self._checked_rpc({"cmd": "verify_pair_code", "code": pin}, timeout_ms=1800)
            else:
                # v2.8.1: PIN-less auto-pair is accepted by the firmware ONLY over the USB
                # cable, so it is never sent over the Wi-Fi/LAN HTTP fallback.
                try:
                    rpc = self._checked_rpc({"cmd": "verify_pair_code", "code": "AUTO"}, timeout_ms=1600,
                                            serial_only=True)
                except RuntimeError as exc:
                    if "did not respond" in str(exc):
                        raise RuntimeError("Device did not respond over USB. Auto-pairing works only over the "
                                           "USB cable; to pair over Wi-Fi, enter the 6-digit PIN shown on "
                                           "the device.") from exc
                    raise
            self._store_session_token(rpc)
            paired_ok = bool(rpc.get("gui_paired", False))
            if not paired_ok:
                raise RuntimeError("Device did not confirm pairing.")
            # v2.9.4: how to pair again after a Bluetooth-mode restart (the PIN is never kept).
            self._paired_via = "pin" if pin else "usb_auto"
            return {
                "ok": True,
                "action": "pair_device",
                "transport_mode": self.transport_mode,
                "wifi_pair_url": self.wifi_pair_url,
                "live_rpc": rpc is not None,
                "gui_paired": paired_ok,
                # The PIN is never put into the message: the GUI writes messages to its activity log.
                "pair_code": self.state.get("pair_code"),
                "message": f"Paired via {self.state.get('pairing_mode', 'Auto')} | OS v{self.state.get('version') or '-'}",
                "device": dict(self.state),
            }

        if action in ("ui_back", "ui_select", "ui_left", "ui_right", "ui_cancel"):
            payload = {"cmd": "ui_input", "input": {"ui_back": "back", "ui_select": "select", "ui_left": "turn", "ui_right": "turn", "ui_cancel": "cancel"}[action]}
            payload["delta"] = -1 if action == "ui_left" else 1
            self._checked_rpc(payload, timeout_ms=15000)
            return {"ok": True, "action": action, "device": copy.deepcopy(self.state)}

        if action == "subghz_set_freq":
            _f = float(params.get("freq", 433.92))
            self._checked_rpc({"cmd": action, "freq": _f})
            # P3 security: keep the cached tune in step so the host band gate sees the real value.
            self.state["cc1101_freq_mhz"] = _f
            return {"ok": True, "action": action, "device": copy.deepcopy(self.state)}

        if action == "show_pair_code":
            rpc = self._checked_rpc({"cmd": "show_pair_code"}, timeout_ms=1500)
            return {
                "ok": True,
                "action": "show_pair_code",
                "pair_code": self.state.get("pair_code"),
                "message": "The 6-digit pairing code is now shown on the Axoltek device screen.",
                "device": dict(self.state),
            }

        if action == "set_clock":
            rpc = self._checked_rpc(
                {
                    "cmd": "set_clock",
                    "day": int(params.get("day", 4)),
                    "hour": int(params.get("hour", 14)),
                    "min": int(params.get("min", 30)),
                    "timer_min": int(params.get("timer_min", 0)),
                },
                timeout_ms=1500,
            )
            return {
                "ok": True,
                "action": "set_clock",
                "message": f"Device Clock updated to {self.state.get('clock', 'FRI 14:30')}",
                "device": dict(self.state),
            }

        if action == "wifi_connect":
            ssid = str(params.get("ssid", "")).strip()
            pw = str(params.get("pass", ""))
            wc_payload: Dict[str, Any] = {"cmd": "wifi_connect", "ssid": ssid, "pass": pw}
            bssid = str(params.get("bssid") or "").strip()
            if bssid:
                if not re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", bssid):
                    raise ValueError("bssid must look like AA:BB:CC:DD:EE:FF")
                wc_payload["bssid"] = bssid
            if params.get("channel") not in (None, "", 0, "0"):
                ch = int(params.get("channel"))
                if not 1 <= ch <= 13:
                    raise ValueError("channel must be 1-13")
                wc_payload["channel"] = ch
            # v2.9.3 (timing audit 1e): the device joins for up to 20 s (incl. DHCP) + 10 s NTP.
            rpc = self._checked_rpc(wc_payload, timeout_ms=34000)
            return {
                "ok": True,
                "action": "wifi_connect",
                "message": f"Wi-Fi Connection to '{ssid}' -> Connected: {self.state.get('wifi_sta_connected')} (IP: {self.state.get('wifi_sta_ip', '0.0.0.0')})",
                "device": dict(self.state),
            }

        if action == "set_rotation":
            rot = int(params.get("rot", 0))
            rpc = self._checked_rpc({"cmd": "set_rotation", "rot": rot}, timeout_ms=1500)
            if not isinstance(rpc, dict):
                self.state["rotation"] = 1 if self.state.get("rotation") == 3 else 3
            return {"ok": True, "action": "set_rotation", "rotation": self.state["rotation"], "device": dict(self.state)}

        if action == "wifi_scan":
            self.state["selected_menu"] = 0
            self.state["menu_title"] = MENU_LABELS[0]
            nets = self.scan_wifi_airspace()
            dev_scan = getattr(self, "last_device_scan", "timeout")
            out = {"ok": True, "action": "wifi_scan", "networks": nets,
                   "device_scan": dev_scan, "device": dict(self.state)}
            # v2.9.3 review: a device scan that did not run (timeout / busy / error) is a fault, never
            # "firmware reports no outcome"; the firmware's own outcome is forwarded when it ran.
            if dev_scan != "ok":
                out["outcome"] = "ERROR"
                out["fault"] = f"device_scan {dev_scan}"
            elif getattr(self, "last_device_outcome", None):
                out["outcome"] = self.last_device_outcome
            return out

        if action == "wifi_promisc":
            wp_payload, dur = self._run_payload("wifi_promisc", params)
            self.state["selected_menu"] = 0
            self.state["menu_title"] = MENU_LABELS[0]
            rpc = self._run_rpc(wp_payload, dur)
            if isinstance(rpc, dict):
                self.state["probe_requests"] = int(rpc.get("probe_requests", 0))
                self.state["eapol_frames"] = int(rpc.get("eapol_frames", 0))
                self.state["deauth_frames"] = int(rpc.get("deauth_frames", 0))
                # v2.9.3 (P1-5): the WIDS verdict uses the measured deauth RATE, not presence.
                self.state["wids_rate_peak_per_s"] = int(rpc.get("wids_rate_peak_per_s", 0) or 0)
                self.state["peak_burst"] = int(rpc.get("peak_burst", 0) or 0)
            promisc = {
                "probe_requests": self.state["probe_requests"],
                "eapol_frames": self.state["eapol_frames"],
                "deauth_frames": self.state["deauth_frames"],
                "wids_rate_peak_per_s": self.state.get("wids_rate_peak_per_s", 0),
                "peak_burst": self.state.get("peak_burst", 0),
            }
            promisc.update(self._outcome_fields(rpc, "beacon_frames", "duration_ms", "analysis_id", "channel",
                                                "listen_ms", "wids_alert", "hop_note"))
            return {
                "ok": True,
                "action": "wifi_promisc",
                "promisc": promisc,
                "device": dict(self.state),
            }

        if action == "evil_portal":
            ssid = str(params.get("ssid", "Axoltek-Guest-Audit"))
            self.state["selected_menu"] = 0
            self.state["menu_title"] = MENU_LABELS[0]
            rpc = self._checked_rpc({"cmd": "evil_portal", "ssid": ssid}, timeout_ms=1800)
            if isinstance(rpc, dict):
                self.state["evil_portal_active"] = bool(rpc.get("evil_portal_active", False))
            else:
                self.state["evil_portal_active"] = not self.state.get("evil_portal_active", False)
            return {
                "ok": True,
                "action": "evil_portal",
                "evil_portal_active": self.state["evil_portal_active"],
                "ssid": ssid,
                "device": dict(self.state),
            }

        if action == "subghz_scan":
            freq = float(params.get("freq", self.state.get("cc1101_freq_mhz", 433.92)))
            sg_payload, dur = self._run_payload("subghz_scan", params, freq=freq)
            self.state["selected_menu"] = 1
            self.state["menu_title"] = MENU_LABELS[1]
            self.state["cc1101_freq_mhz"] = freq
            rpc = self._run_rpc(sg_payload, dur)
            # v2.9.3 (1d): only what the device measured; no placeholder code / RSSI / bits.
            captured = bool(rpc.get("signal_captured", False))
            raw_hex = rpc.get("code_hex") if captured else None
            if isinstance(raw_hex, str) and raw_hex and not raw_hex.lower().startswith("0x"):
                raw_hex = "0x" + raw_hex
            self.state["last_subghz"] = {
                "freq_mhz": float(rpc.get("freq_mhz", freq)),
                "peak_rssi_dbm": _num_or_none(rpc.get("peak_rssi_dbm")),
                "signal_captured": captured,
                "code_hex": raw_hex.upper().replace("0X", "0x") if isinstance(raw_hex, str) and raw_hex else None,
                "bit_length": _num_or_none(rpc.get("bit_length")) if captured else None,
                "encoding": str(rpc.get("encoding") or "") if captured else "",
            }
            # v2.9.5 review: the capture policy verdict (FIXED = playable, else evidence only).
            self.state["last_subghz"].update(self._outcome_fields(
                rpc, "duration_ms", "analysis_id", "rf_class", "playable", "vault", "presses_captured", "note"))
            return {"ok": True, "action": "subghz_scan", "subghz": self.state["last_subghz"], "device": dict(self.state)}

        if action == "subghz_hop":
            self.state["selected_menu"] = 1
            self.state["menu_title"] = MENU_LABELS[1]
            # v2.9.3 (1b): a RunScreen run now (500 ms x 4 bands x 3 passes), keepalive window.
            rpc = self._run_rpc({"cmd": "subghz_hop"}, self._spec_default_ms("subghz_hop"))
            sub = dict(self.state["last_subghz"])
            if rpc.get("best_freq_mhz") is not None:
                best = float(rpc.get("best_freq_mhz"))
                self.state["cc1101_freq_mhz"] = best
                sub["freq_mhz"] = best
                sub["peak_rssi_dbm"] = _num_or_none(rpc.get("peak_rssi_dbm"))
                sub["encoding"] = str(rpc.get("encoding") or "")
            sub.update(self._outcome_fields(rpc, "dwell_ms", "passes", "analysis_id"))
            self.state["last_subghz"] = sub
            return {"ok": True, "action": "subghz_hop", "subghz": sub, "device": dict(self.state)}

        if action == "subghz_tx":
            self.state["selected_menu"] = 1
            self.state["menu_title"] = MENU_LABELS[1]
            tx_payload: Dict[str, Any] = {"cmd": "subghz_tx"}
            if params.get("freq") not in (None, ""):
                tx_payload["freq"] = float(params["freq"])
            region = str(params.get("region") or "").strip().upper()
            if region:
                if not re.fullmatch(r"[A-Z]{2,4}", region):
                    raise ValueError("region must be a 2-4 letter code such as NZ")
                tx_payload["region"] = region  # the device runs its own band gate too (v2.9 R5)
            rpc = self._checked_rpc(tx_payload, timeout_ms=4000)
            return {
                "ok": True,
                "action": "subghz_tx",
                "transmitted": bool(rpc.get("transmitted", True)),
                "freq_mhz": rpc.get("freq_mhz", self.state["cc1101_freq_mhz"]),
                "message": f"Replayed Sub-GHz pulse train on {rpc.get('freq_mhz', self.state['cc1101_freq_mhz'])} MHz",
                "rpc": strip_result_secrets(rpc),
                "device": dict(self.state),
            }

        if action == "nfc_scan":
            self.state["selected_menu"] = 2
            self.state["menu_title"] = MENU_LABELS[2]
            nfc_payload, dur = self._run_payload("nfc_scan", params)
            rpc = self._run_rpc(nfc_payload, dur)
            if isinstance(rpc, dict):
                self.state["last_nfc"] = {
                    "detected": bool(rpc.get("detected", False)),
                    "uid_hex": str(rpc.get("uid_hex", "NONE")),
                    "card_type": str(rpc.get("card_type", "Ready (Tap 13.56MHz Badge)")),
                    "cloneable_risk": bool(rpc.get("cloneable_risk", False)),
                    "default_keys_vulnerable": bool(rpc.get("default_keys_vulnerable", False)),
                }
                # Never the working key; outcome / fault say "nothing found" vs "reader fault".
                self.state["last_nfc"].update(self._outcome_fields(rpc, "pn532_ready", "duration_ms", "analysis_id", "hint"))
            return {"ok": True, "action": "nfc_scan", "nfc": self.state["last_nfc"], "device": dict(self.state)}

        if action == "ble_scan":
            self.state["selected_menu"] = 3
            self.state["menu_title"] = MENU_LABELS[3]
            ble_payload, dur = self._run_payload("ble_scan", params)
            rpc = self._run_rpc(ble_payload, dur)
            info = self.restart_info(rpc)
            if info:
                # v2.9.4: the device restarts into Bluetooth mode and scans there; the result is
                # the run's analysis record (counts only, names masked by the firmware).
                restart = self.await_device_restart(info, wait_run=True,
                                                    run_budget_ms=int(rpc.get("duration_ms") or dur))
                if not restart.get("reconnected"):
                    raise DeviceRejected("The device did not come back after restarting into Bluetooth mode. "
                                         "Check the USB cable, then try again.", "restart_timeout")
                if not restart.get("seq_reached"):
                    raise DeviceRejected("The device restarted into Bluetooth mode but the BLE scan did not "
                                         "report back in time.", "restart_seq_timeout")
                last = restart.get("last") or {}
                rec = self._analysis_record(str(last.get("analysis_id") or "")) or {}
                rpc = dict(rec)
                rpc["outcome"] = last.get("outcome") or rec.get("outcome")
                if last.get("reason") and str(rpc.get("outcome") or "").upper() == "ERROR":
                    rpc["fault"] = last.get("reason")
                    rpc["ble_init_failed"] = True
                rpc["analysis_id"] = last.get("analysis_id") or rec.get("id")
                rpc["ble_mode"] = True
                self.state["bt_restart"] = {k: restart.get(k) for k in ("mode", "repair", "expect_seq", "seq_reached")}
            if isinstance(rpc, dict):
                # v2.9.3 (1d): None when the device did not report a value (fault / older fw).
                faulted = bool(rpc.get("ble_init_failed")) or str(rpc.get("outcome") or "").upper() == "ERROR"
                self.state["last_ble"] = {
                    "total_devices": None if faulted else _num_or_none(rpc.get("total_devices")),
                    "tracker_count": None if faulted else _num_or_none(rpc.get("tracker_count")),
                    "skimmer_candidates": None if faulted else _num_or_none(rpc.get("skimmer_candidates")),
                    "strongest_device": None if faulted else (rpc.get("strongest_device") or None),
                    "strongest_rssi": None if faulted else _num_or_none(rpc.get("strongest_rssi")),
                    # v2.9.3 (P1-9): only separated trackers seen in two scans raise a finding.
                    "separated_persistent": None if faulted else _num_or_none(rpc.get("separated_persistent")),
                }
                self.state["last_ble"].update(self._outcome_fields(
                    rpc, "ble_init_failed", "duration_ms", "analysis_id", "apple_findmy", "apple_separated",
                    "smarttag", "tile", "google_fmdn", "bredr_note"))
            return {"ok": True, "action": "ble_scan", "ble": self.state["last_ble"], "device": dict(self.state)}

        if action == "nrf24_sweep":
            self.state["selected_menu"] = 3
            self.state["menu_title"] = MENU_LABELS[3]
            nrf_payload, dur = self._run_payload("nrf24_sweep", params)
            rpc = self._run_rpc(nrf_payload, dur)
            if isinstance(rpc, dict):
                faulted = str(rpc.get("outcome") or "").upper() == "ERROR" or rpc.get("nrf24_ready") is False
                self.state["last_nrf24"] = {
                    "peak_channel": None if faulted else _num_or_none(rpc.get("peak_channel")),
                    "active_channels": None if faulted else _num_or_none(rpc.get("active_channels")),
                    "dongle_candidate": False if faulted else bool(rpc.get("dongle_candidate", False)),
                    "decoded_frames": 0 if faulted else int(rpc.get("decoded_frames", 0) or 0),
                }
                self.state["last_nrf24"].update(self._outcome_fields(rpc, "nrf24_ready", "duration_ms", "passes",
                                                                     "analysis_id", "activity_seen", "verdict",
                                                                     "wifi_excluded"))
            return {"ok": True, "action": "nrf24_sweep", "nrf24": self.state["last_nrf24"], "device": dict(self.state)}

        if action in ("ir_tx", "ir_rx"):
            self.state["selected_menu"] = 4
            self.state["menu_title"] = MENU_LABELS[4]
            if action == "ir_rx":
                ir_payload, dur = self._run_payload("ir_rx", params)
                rpc = self._run_rpc(ir_payload, dur)
            else:
                tx_payload_ir: Dict[str, Any] = {"cmd": action}
                # v2.9.2: carrier retry (36/38/40/56 kHz) and replay of the last capture.
                carrier = _ir_carrier_param(params)
                if carrier:
                    tx_payload_ir["carrier_hz"] = carrier
                if params.get("replay") in (True, "true", "1", 1):
                    tx_payload_ir["replay"] = True
                rpc = self._checked_rpc(tx_payload_ir, timeout_ms=2200)
            if action == "ir_rx" and isinstance(rpc, dict) and not rpc.get("captured"):
                # v2.9.3 (1d): a failed capture clears the stale code instead of showing the last one.
                self.state["last_ir"]["code_hex"] = None
                self.state["last_ir"]["protocol"] = None
            elif isinstance(rpc, dict) and rpc.get("code_hex"):
                raw_ir = str(rpc.get("code_hex"))
                self.state["last_ir"]["code_hex"] = raw_ir if raw_ir.startswith("0x") else ("0x" + raw_ir.upper())
                if action == "ir_rx" and rpc.get("protocol"):
                    self.state["last_ir"]["protocol"] = str(rpc.get("protocol"))
            ir = dict(self.state["last_ir"])
            if action == "ir_rx" and isinstance(rpc, dict):
                ir.update(self._outcome_fields(rpc, "captured", "protocol", "duration_ms", "analysis_id",
                                               *IR_RESULT_FIELDS))
            elif isinstance(rpc, dict):
                ir.update(self._outcome_fields(rpc, "transmitted", "protocol", *IR_RESULT_FIELDS))
            return {"ok": True, "action": action, "ir": ir, "device": dict(self.state)}

        if action == "universal_remote":
            menu_idx = int(params.get("menu", 1))
            self.state["selected_menu"] = menu_idx
            self.state["menu_title"] = MENU_LABELS[menu_idx]
            rpc = self._run_rpc({"cmd": "universal_remote", "menu": menu_idx}, 15000)
            # v2.9.8 review: firmware >= 2.9.8 only STAGES the quick sweep (staged: true): the device
            # opens a START card and sends nothing until a physical wheel press there.
            staged = bool(rpc.get("staged")) if isinstance(rpc, dict) else False
            default_summary = ("Staged: press the wheel on the device to start the sweep." if staged
                               else "No result from the device.")
            out = {
                "ok": True,
                "action": "universal_remote",
                "staged": staged,
                "brands_sent": int(rpc.get("brands_sent", 0) or 0) if isinstance(rpc, dict) else 0,
                "summary": str(rpc.get("summary", default_summary))[:160] if isinstance(rpc, dict) else default_summary,
                "device": dict(self.state),
            }
            if staged:
                out["awaiting"] = "device_click_to_start"
                out["physical_confirm_required"] = True
            if isinstance(rpc, dict):
                # rf_sent false + "blocked: <reason>" in summary when the on-device gate refused 433.92 MHz.
                out.update(self._outcome_fields(rpc, "rf_sent"))
            return out

        if action == "mic_listen":
            self.state["selected_menu"] = 6
            self.state["menu_title"] = MENU_LABELS[6]
            # v2.9.3 (1b): RunScreen run, 5 s default from run_specs (was 450 ms), keepalive window.
            mic_payload, dur = self._run_payload("mic_listen", params)
            rpc = self._run_rpc(mic_payload, dur)
            self.state["ambient_db_spl"] = _num_or_none(rpc.get("ambient_db_spl"))
            self.state["voice_detected"] = bool(rpc.get("voice_detected", False))
            audio = {
                "ambient_db_spl": self.state["ambient_db_spl"],
                "voice_detected": self.state["voice_detected"],
            }
            # v2.9.3 (timing audit P2-5): Leq / Lmax / Lmin in uncalibrated dB(A) (None when absent).
            for k in ("leq_dba", "lmax_dba", "lmin_dba"):
                audio[k] = _num_or_none(rpc.get(k))
            if rpc.get("unit"):
                audio["unit"] = str(rpc.get("unit"))[:16]
            audio.update(self._outcome_fields(rpc, "samples", "duration_ms", "analysis_id"))
            return {
                "ok": True,
                "action": "mic_listen",
                "audio": audio,
                "device": dict(self.state),
            }

        if action == "fox_hunt":
            self.state["selected_menu"] = 6
            self.state["menu_title"] = MENU_LABELS[6]
            rpc = self._checked_rpc({"cmd": "fox_hunt"}, timeout_ms=1500)
            if isinstance(rpc, dict):
                self.state["fox_hunt_active"] = bool(rpc.get("fox_hunt_active", False))
            else:
                self.state["fox_hunt_active"] = not self.state.get("fox_hunt_active", False)
            return {"ok": True, "action": "fox_hunt", "fox_hunt_active": self.state["fox_hunt_active"], "device": dict(self.state)}

        if action == "nav":
            menu_idx = max(0, min(len(MENU_LABELS) - 1, int(params.get("menu", 0))))
            self.state["selected_menu"] = menu_idx
            self.state["menu_title"] = MENU_LABELS[menu_idx]
            rpc_payload: Dict[str, Any] = {"cmd": "nav", "menu": menu_idx}
            if "submenu_open" in params:
                self.state["submenu_open"] = bool(params["submenu_open"])
                rpc_payload["submenu_open"] = self.state["submenu_open"]
            if "submenu_idx" in params:
                self.state["submenu_idx"] = int(params["submenu_idx"])
                rpc_payload["submenu_idx"] = self.state["submenu_idx"]
            if "execute" in params:
                rpc_payload["execute"] = bool(params["execute"])
                if rpc_payload["execute"]:
                    self.state["submenu_open"] = False
            self._checked_rpc(rpc_payload, timeout_ms=15000)
            return {"ok": True, "action": "nav", "selected_menu": menu_idx, "device": dict(self.state)}

        if action == "wifi_llm_config":
            prov = str(params.get("provider", "ollama"))
            url = str(params.get("ollama_url", "http://127.0.0.1:11434"))
            payload = {"cmd": "wifi_llm_config", "provider": prov, "ollama_url": url,
                       # v2.9.3 (P1-12 / P2-10): the device model (platform default) and a
                       # GET /api/tags reachability probe right after the commit.
                       "model": str(params.get("model") or "llama3.2:3b"), "probe": True}
            if "api_key" in params:
                payload["api_key"] = str(params["api_key"])
            rpc = self._checked_rpc(payload, timeout_ms=9000, secret="api_key" in payload)
            probe = rpc.get("ollama_probe") if isinstance(rpc, dict) else None
            return {"ok": True, "action": "wifi_llm_config", "provider": prov, "ollama_url": url,
                    "model": payload["model"], "ollama_probe": probe, "device": dict(self.state)}

        if action == "gui_prompt":
            text = str(params.get("text", ""))[:40]
            self.state["last_prompt"] = text
            self._checked_rpc({"cmd": "gui_prompt", "text": text}, timeout_ms=1200)
            return {"ok": True, "action": "gui_prompt", "text": text, "device": dict(self.state)}

        if action == "field_log_get":
            rpc = self._checked_rpc({"cmd": "field_log_get"}, timeout_ms=1500)
            if isinstance(rpc, dict) and isinstance(rpc.get("checkpoints"), list):
                self.state["field_checkpoints"] = rpc["checkpoints"]
            return {"ok": True, "action": "field_log_get", "checkpoints": self.state["field_checkpoints"], "device": dict(self.state)}

        if action == "field_log_mark":
            step = max(0, min(4, int(params.get("step", 0))))
            self.state["selected_menu"] = 7
            self.state["menu_title"] = MENU_LABELS[7]
            self.state["field_checkpoints"][step]["completed"] = True
            self._checked_rpc({"cmd": "field_log_mark", "step": step + 1}, timeout_ms=1500)
            return {"ok": True, "action": "field_log_mark", "checkpoints": self.state["field_checkpoints"], "device": dict(self.state)}

        if action == "save_wifi":
            ssid = str(params.get("ssid", ""))
            pw = str(params.get("pass", ""))  # whitespace preserved on purpose
            connect = bool(params.get("connect", False))
            rpc = self._checked_rpc(
                {"cmd": "save_wifi", "ssid": ssid, "pass": pw, "connect": connect},
                timeout_ms=9000 if connect else 2000, secret=True,
            )
            return {
                "ok": True,
                "action": "save_wifi",
                "connected": bool(self.state.get("wifi_sta_connected")) if connect else None,
                "message": f"Wi-Fi credentials saved to device for '{ssid}'" + (" and connected" if connect else ""),
                "device": dict(self.state),
            }

        if action == "save_secret":
            target = str(params.get("target", "llm_key"))
            if target not in SAVE_SECRET_TARGETS:
                raise ValueError("save_secret target must be one of: " + ", ".join(sorted(SAVE_SECRET_TARGETS)))
            value = str(params.get("value", ""))
            payload = {"cmd": "save_secret", "target": target, "value": value}
            if "provider" in params:
                payload["provider"] = str(params["provider"])
            self._checked_rpc(payload, timeout_ms=2400, secret=True)
            masked = (value[:4] + "..." + value[-3:]) if len(value) > 8 else ("(set)" if value else "(cleared)")
            return {
                "ok": True,
                "action": "save_secret",
                "target": target,
                "masked": masked,  # P3: never echo the raw secret, whatever the target
                "device": dict(self.state),
            }

        if action == "tz_list":
            rpc = self._checked_rpc({"cmd": "tz_list"}, timeout_ms=2000)
            return {"ok": True, "action": "tz_list", "zones": rpc.get("zones", []),
                    "tz_index": rpc.get("tz_index", 0), "device": dict(self.state)}

        if action == "set_tz":
            payload = {"cmd": "set_tz"}
            if "index" in params:
                payload["index"] = int(params["index"])
            if "label" in params:
                payload["label"] = str(params["label"])
            rpc = self._checked_rpc(payload, timeout_ms=6000)
            return {"ok": True, "action": "set_tz", "timezone": rpc.get("timezone"),
                    "time_synced": rpc.get("time_synced"), "clock": rpc.get("clock"),
                    "device": dict(self.state)}

        if action == "ntp_sync":
            # v2.9.3 (timing audit 1e): the device waits up to 10 s on its RunScreen.
            rpc = self.send_rpc({"cmd": "ntp_sync"}, timeout_ms=NTP_SYNC_TIMEOUT_MS, keepalive=True)
            ok = isinstance(rpc, dict) and rpc.get("status") == "ok"
            return {"ok": ok, "action": "ntp_sync",
                    "time_synced": (rpc or {}).get("time_synced", False),
                    "clock": (rpc or {}).get("clock", self.state.get("clock")),
                    "device": dict(self.state)}

        if action == "clear_captures":
            self._checked_rpc({"cmd": "clear_captures"}, timeout_ms=2500)
            return {
                "ok": True,
                "action": "clear_captures",
                "message": "Formatted 'axoltek_cap' NVS Capture Vault (RF, NFC, IR & Field Walk captures cleared).",
                "device": dict(self.state),
            }

        if action == "factory_reset":
            # Destructive: require explicit confirm. Device reboots; the RPC reply
            # may not arrive, so a timeout/None here is treated as success.
            if not bool(params.get("confirm", False)):
                raise ValueError("Factory reset requires confirm=true")
            try:
                self.send_rpc({"cmd": "factory_reset", "confirm": True}, timeout_ms=2500)
            except Exception:
                pass
            return {"ok": True, "action": "factory_reset",
                    "message": "Factory reset sent. Device wipes settings and reboots.",
                    "device": dict(self.state)}

        if action == "radio_play":
            payload = {"cmd": "radio_play"}
            if params.get("url"):
                payload["url"] = str(params["url"])
                payload["name"] = str(params.get("name", "GUI Stream"))
            else:
                payload["preset"] = int(params.get("preset", 0))
            rpc = self._checked_rpc(payload, timeout_ms=9000)
            return {"ok": True, "action": "radio_play",
                    "playing": rpc.get("playing", self.state.get("radio_playing")),
                    "station": rpc.get("station", self.state.get("radio_station")),
                    "device": dict(self.state)}

        if action == "radio_stop":
            self._checked_rpc({"cmd": "radio_stop"}, timeout_ms=3000)
            return {"ok": True, "action": "radio_stop", "device": dict(self.state)}

        if action == "radio_volume":
            vol = int(params.get("volume", self.state.get("radio_volume", 12)))
            rpc = self._checked_rpc({"cmd": "radio_volume", "volume": vol}, timeout_ms=2000)
            return {"ok": True, "action": "radio_volume",
                    "volume": rpc.get("volume", vol), "device": dict(self.state)}

        if action == "radio_list":
            rpc = self._checked_rpc({"cmd": "radio_list"}, timeout_ms=2000)
            return {"ok": True, "action": "radio_list",
                    "stations": rpc.get("stations", []), "device": dict(self.state)}

        if action == "set_volume":
            vol = int(params.get("volume", self.state.get("radio_volume", 12)))
            rpc = self._checked_rpc({"cmd": "set_volume", "volume": vol}, timeout_ms=2000)
            return {"ok": True, "action": "set_volume",
                    "volume": rpc.get("volume", vol), "device": dict(self.state)}

        if action == "test_tone":
            self._checked_rpc({"cmd": "test_tone"}, timeout_ms=3000)
            return {"ok": True, "action": "test_tone", "device": dict(self.state)}

        if action == "saved_vault_list":
            rpc = self._checked_rpc({"cmd": "saved_vault_list"}, timeout_ms=2500)
            remotes = [dict(r, playable=saved_remote_playable(r)) if isinstance(r, dict) else r
                       for r in (rpc.get("remotes") or [])]   # v2.9.5: legacy RF entries -> not playable
            for r in remotes:
                if isinstance(r, dict) and not r.get("is_ir"):
                    r.setdefault("rf_class", "UNKNOWN")
            return {"ok": True, "action": "saved_vault_list", "remotes": remotes, "nfc_tags": rpc.get("nfc_tags", []), "device": dict(self.state)}

        if action == "play_saved_remote":
            slot = int(params.get("slot", 0))
            # v2.9.5: only a verified FIXED sub-GHz code is replayed. The firmware refuses
            # too ("not_replayable"); this check stops it before the radio is touched.
            entry = self._saved_remote_entry(slot)
            if entry is not None and not saved_remote_playable(entry):
                raise DeviceRejected(
                    "Not replayed: this saved remote is " + str(entry.get("rf_class") or "UNKNOWN")
                    + ". " + SAVED_REMOTE_EVIDENCE_NOTE + " Re-capture it (2-3 presses) to verify.",
                    "not_replayable")
            play_payload: Dict[str, Any] = {"cmd": "play_saved_remote", "slot": slot}
            carrier = _ir_carrier_param(params)
            if carrier:
                play_payload["carrier_hz"] = carrier
            rpc = self._checked_rpc(play_payload, timeout_ms=3500)
            out = {"ok": True, "action": "play_saved_remote", "slot": slot, "transmitted": rpc.get("transmitted", False), "device": dict(self.state)}
            if isinstance(rpc, dict):
                # v2.9.2: IR slots report protocol/bits/carrier/repeats; RF slots repeats + gap.
                out.update(self._outcome_fields(rpc, "protocol", "gap_us", "reason", *IR_RESULT_FIELDS))
            return out

        if action == "delete_saved_remote":
            # v2.9.5: deletes one slot (never transmits). code_hex guards against a stale list.
            slot = int(params.get("slot", -1))
            payload: Dict[str, Any] = {"cmd": "delete_saved_remote", "slot": slot}
            code = str(params.get("code_hex") or "").strip()
            if code:
                payload["code_hex"] = code
            rpc = self._checked_rpc(payload, timeout_ms=2500)
            return {"ok": True, "action": "delete_saved_remote", "slot": slot, "deleted": bool(rpc.get("deleted")),
                    "saved_remote_count": rpc.get("saved_remote_count"), "device": dict(self.state)}

        if action == "emulate_saved_nfc":
            slot = int(params.get("slot", 0))
            dur = int(params.get("duration_ms", 2500))
            rpc = self._checked_rpc({"cmd": "emulate_saved_nfc", "slot": slot, "duration_ms": dur}, timeout_ms=dur + 1500)
            return {"ok": True, "action": "emulate_saved_nfc", "slot": slot, "polled": rpc.get("polled", False), "uid_hex": rpc.get("uid_hex", "NONE"), "device": dict(self.state)}

        if action == "clone_saved_nfc":
            slot = int(params.get("slot", 0))
            dur = int(params.get("duration_ms", 2500))
            rpc = self._checked_rpc({"cmd": "clone_saved_nfc", "slot": slot, "duration_ms": dur}, timeout_ms=dur + 1500)
            return {"ok": True, "action": "clone_saved_nfc", "slot": slot, "cloned": rpc.get("cloned", False), "uid_hex": rpc.get("uid_hex", "NONE"), "device": dict(self.state)}

        if action in MODULE_RPC_COMMANDS:
            return self._module_rpc(action, params)

        if action == "home_install":
            return self._home_install(params or {})

        if action in V29_RPC_COMMANDS:
            return self._v29_rpc(action, params)

        if action == "device_events":
            return {"ok": True, "action": action, "events": self.drain_device_events(),
                    "device": copy.deepcopy(self.state)}

        if action == "status":
            return self.get_status()
        raise ValueError("Unknown device action: " + action)


_SHARED_BRIDGE: Optional[AxoltekDeviceBridge] = None


def get_shared_bridge() -> AxoltekDeviceBridge:
    global _SHARED_BRIDGE
    if _SHARED_BRIDGE is None:
        _SHARED_BRIDGE = AxoltekDeviceBridge()
    return _SHARED_BRIDGE

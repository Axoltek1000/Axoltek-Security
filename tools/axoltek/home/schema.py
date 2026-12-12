# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Appliance Profile schema v1 : validation shared by the GUI importers.

The limits equal the device's profile limits (the device firmware is proprietary, unpublished and not covered by the Apache License 2.0). The JSON
Schema document (appliance_profile.schema.json, next to this file) describes the shape; this
module adds the semantic rules a JSON Schema cannot express (RFC1918 hosts, importer source vs
transport, per-class code rules). All input is treated as untrusted.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from . import ircodes, rawpack, txgate

SCHEMA_VERSION = 1
SCHEMA_PATH = Path(__file__).with_name("appliance_profile.schema.json")

MAX_BUTTONS = 64
MAX_EDGES_CLIMATE = 1536
MAX_EDGES_OTHER = 512
CARRIER_MIN_HZ = 30000
CARRIER_MAX_HZ = 60000
MAX_REPEATS = 5
MAX_FRAMES = 6            # v2.9.6 review: RAW frames per press (== HOME_PROFILE_MAX_FRAMES)
MAX_PERIOD_MS = 1000      # RAW frame period (== HOME_PROFILE_MAX_PERIOD_MS)
MAX_AIM_VARIANT = 5       # v2.9.7 A2 (IR16): aim helper variants 0-5 (== HOME_PROFILE_MAX_AIM_VARIANT)
MAX_EASY_KEYS = 7         # v2.9.7 A2 (HX23): large-button remote keys (+ MORE = 8 tiles)
MAX_LABEL = 32
MAX_ID = 32
MAX_PROFILE_BYTES = 15 * 1024

TRANSPORTS = ("ir", "subghz", "nrf24", "lan", "ble")
CODE_KINDS = ("discrete_on", "discrete_off", "toggle", "other")
PROVENANCE_SOURCES = ("learned", "flipper-irdb", "flipper-fw", "smartir", "builtin", "host-gen", "irdb-local",
                      "user-import",   # v2.9.6 A1: a Pronto / LIRC / Flipper file the user supplied
                      "ha-irp",        # v2.9.8 R1: Home Assistant infrared-protocols tables (MIT)
                      "axoltek-climate")   # v2.9.9 R2 (U1): heat pump set-up (Axoltek climate protocol family, no codes)
# Importers of code databases: none of them may ever produce a sub-GHz (or any radio) profile.
IR_IMPORTER_SOURCES = ("flipper-irdb", "flipper-fw", "smartir", "irdb-local", "user-import")
# Classes rejected at import (capture / classify records only): the gate's banned list.
REJECTED_CLASSES = txgate.BANNED_CLASSES
CLASSES = txgate.PROFILE_CLASSES

_ID_RE = re.compile(r"^[a-z0-9_]{1,%d}$" % MAX_ID)
_KEY_RE = re.compile(r"^[a-z0-9_]{1,24}$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=]*$")


class ProfileError(ValueError):
    def __init__(self, errors: List[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def _printable(s: Any, limit: int) -> bool:
    return isinstance(s, str) and 0 < len(s) <= limit and all(0x20 <= ord(ch) < 0x7F for ch in s)


def _is_rfc1918(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in ipaddress.ip_network(n)
                                   for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _raw_edge_count(code: Dict[str, Any]) -> int:
    if isinstance(code.get("raw"), list):
        return len(code["raw"])
    n = code.get("raw_edges")
    return int(n) if isinstance(n, int) and not isinstance(n, bool) else 0


def validate_profile(profile: Any) -> List[str]:
    """Every rule the profile breaks (empty list = valid)."""
    errs: List[str] = []
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    if len(json.dumps(profile)) > MAX_PROFILE_BYTES:
        errs.append(f"profile larger than {MAX_PROFILE_BYTES} bytes")
    if profile.get("schema") != SCHEMA_VERSION:
        errs.append(f"schema must be {SCHEMA_VERSION}")
    if not isinstance(profile.get("id"), str) or not _ID_RE.match(profile["id"]):
        errs.append("id: lowercase letters, digits and _ only (max 32)")
    if not _printable(profile.get("name"), MAX_LABEL):
        errs.append("name: printable text, max 32 characters")
    cls = profile.get("class")
    if cls in REJECTED_CLASSES:
        errs.append(f"class '{cls}' is a security / access class: rejected at import (capture and classify only)")
    elif cls not in CLASSES:
        errs.append(f"class '{cls}' is not an appliance class")
    transport = profile.get("transport")
    if transport not in TRANSPORTS:
        errs.append("transport must be one of " + ", ".join(TRANSPORTS))
    prov = profile.get("provenance") if isinstance(profile.get("provenance"), dict) else {}
    source = prov.get("source")
    if source not in PROVENANCE_SOURCES:
        errs.append("provenance.source must be one of " + ", ".join(PROVENANCE_SOURCES))
    if source in IR_IMPORTER_SOURCES and transport != "ir":
        errs.append(f"an importer ({source}) may only produce IR profiles, never '{transport}'")
    if profile.get("powers") is not None:
        # v2.9.6 review: same rule as the device: socket only, and an
        # appliance class (a socket that powers a heater inherits G-HEAT; security classes refused).
        if cls != "socket":
            errs.append("powers only applies to a socket")
        elif profile["powers"] not in CLASSES or profile["powers"] in REJECTED_CLASSES:
            errs.append("powers must name an appliance class")

    ir = profile.get("ir") if isinstance(profile.get("ir"), dict) else {}
    carrier = ir.get("carrier_hz", 38000)
    if not isinstance(carrier, int) or not CARRIER_MIN_HZ <= carrier <= CARRIER_MAX_HZ:
        errs.append(f"ir.carrier_hz must be {CARRIER_MIN_HZ}-{CARRIER_MAX_HZ}")
    rep = ir.get("repeat", 1)
    if not isinstance(rep, int) or not 0 <= rep <= MAX_REPEATS:
        errs.append(f"ir.repeat must be 0-{MAX_REPEATS}")
    aim = ir.get("aim_variant", 0)
    if not isinstance(aim, int) or isinstance(aim, bool) or not 0 <= aim <= MAX_AIM_VARIANT:
        errs.append(f"ir.aim_variant must be 0-{MAX_AIM_VARIANT}")
    if "room" in profile and profile["room"] != "" and not _printable(profile.get("room"), MAX_LABEL):
        errs.append("room: printable text, max 32 characters")

    if transport == "lan":
        lan = profile.get("lan") if isinstance(profile.get("lan"), dict) else {}
        host = str(lan.get("host") or "")
        if not _is_rfc1918(host):
            errs.append("lan.host must be a private RFC1918 IPv4 address (no names, no public hosts)")
        if any(k in lan for k in ("password", "token", "secret", "key", "credential")):
            errs.append("lan profiles hold a credential_ref only, never the credential")
    if transport == "subghz":
        sg = profile.get("subghz") if isinstance(profile.get("subghz"), dict) else {}
        if not isinstance(sg.get("freq_mhz"), (int, float)):
            errs.append("subghz.freq_mhz is required")

    # v2.9.9 R2 (U1): a climate ENGINE profile (device set-up wizard) names an Axoltek climate protocol family;
    # its single Off button carries {"engine": "climate"} and is built on the device (same rules as hrValidate).
    engine = _engine_errors(profile, errs)

    buttons = profile.get("buttons")
    if not isinstance(buttons, list) or not buttons:
        errs.append("buttons: at least one button")
        buttons = []
    if len(buttons) > MAX_BUTTONS:
        errs.append(f"more than {MAX_BUTTONS} buttons")
    edge_limit = MAX_EDGES_CLIMATE if cls == "climate" else MAX_EDGES_OTHER
    seen = set()
    for i, b in enumerate(buttons[:MAX_BUTTONS + 1]):
        if not isinstance(b, dict):
            errs.append(f"button {i}: must be an object")
            continue
        key = b.get("key")
        if not isinstance(key, str) or not _KEY_RE.match(key):
            errs.append(f"button {i}: key must be lowercase letters, digits and _")
        elif key in seen:
            errs.append(f"button {i}: duplicate key '{key}'")
        else:
            seen.add(key)
        if "label" in b and not _printable(b["label"], MAX_LABEL):
            errs.append(f"button {i}: label must be printable, max {MAX_LABEL}")
        kind = b.get("code_kind", "other")
        if kind not in CODE_KINDS:
            errs.append(f"button {i}: code_kind must be one of " + ", ".join(CODE_KINDS))
        if b.get("off_verified") and kind != "discrete_off":
            errs.append(f"button {i}: off_verified only applies to a discrete_off code")
        code = b.get("code") if isinstance(b.get("code"), dict) else None
        if code is None:
            errs.append(f"button {i}: code is required")
            continue
        if "engine" in code:
            if not engine or code.get("engine") != "climate" or len(code) != 1:
                errs.append(f"button {i}: an engine code only belongs to a climate engine profile")
            continue
        if "raw_b64" in code and not (isinstance(code["raw_b64"], str) and _B64_RE.match(code["raw_b64"])):
            errs.append(f"button {i}: raw_b64 must be base64")
        if _raw_edge_count(code) > edge_limit:
            errs.append(f"button {i}: raw code has more than {edge_limit} edges")
        if "raw_b64" in code and isinstance(code.get("raw_b64"), str) and _B64_RE.match(code["raw_b64"]):
            # v2.9.6 A1: the packed timings must decode and match raw_edges (device re-checks too)
            try:
                n = len(rawpack.unpack(code["raw_b64"], edge_limit))
                if code.get("raw_edges") not in (None, n):
                    errs.append(f"button {i}: raw_edges does not match the packed timings")
            except rawpack.RawPackError as e:
                errs.append(f"button {i}: raw_b64: {e}")
        elif "proto" in code:
            # v2.9.6 A1: decoded codes must name a protocol the device can synthesise
            if not ircodes.bits_ok(code.get("proto"), code.get("bits")):
                errs.append(f"button {i}: unknown protocol / bit count {code.get('proto')}/{code.get('bits')}")
            if not (isinstance(code.get("data"), str) and re.fullmatch(r"(0x)?[0-9A-Fa-f]{1,16}", code["data"])):
                errs.append(f"button {i}: data must be a hex string")
        cc = code.get("carrier_hz")
        if cc is not None and (not isinstance(cc, int) or not CARRIER_MIN_HZ <= cc <= CARRIER_MAX_HZ):
            errs.append(f"button {i}: carrier_hz must be {CARRIER_MIN_HZ}-{CARRIER_MAX_HZ}")
        fr = code.get("frames")
        if fr is not None and (not isinstance(fr, int) or isinstance(fr, bool) or not 1 <= fr <= MAX_FRAMES):
            errs.append(f"button {i}: frames must be 1-{MAX_FRAMES}")
        pm = code.get("period_ms")
        if pm is not None and (not isinstance(pm, int) or isinstance(pm, bool) or not 0 <= pm <= MAX_PERIOD_MS):
            errs.append(f"button {i}: period_ms must be 0-{MAX_PERIOD_MS}")

    easy = profile.get("easy_keys")
    if easy is not None:
        # v2.9.7 A2 (HX23): the large-button remote shows these keys (same rule as hrValidate)
        if not isinstance(easy, list) or len(easy) > MAX_EASY_KEYS:
            errs.append(f"easy_keys: a list of at most {MAX_EASY_KEYS} button keys")
        elif any(not isinstance(k, str) or k not in seen for k in easy):
            errs.append("easy_keys: every entry must be a key of this profile")

    safety = profile.get("safety") if isinstance(profile.get("safety"), dict) else {}
    if (cls in txgate.HEAT_CLASSES or cls in txgate.LIMIT_CLASSES) and safety.get("unattended_on"):
        errs.append(f"class '{cls}' can never be switched on unattended (G-HEAT / limit class)")
    return errs


def _engine_errors(profile: Dict[str, Any], errs: List[str]) -> bool:
    """True when the profile is a climate engine profile (errors appended to errs)."""
    cl = profile.get("climate")
    if not isinstance(cl, dict) or cl.get("engine") != "axoltek-climate":
        return False
    from . import climate_catalog as cc          # local: keeps the schema import light
    if profile.get("class") != "climate":
        errs.append("climate engine: class must be climate")
    proto, model = cl.get("protocol"), cl.get("model", -1)
    fams = {(c["protocol"], c["model"]): c for e in cc.entries() for c in e["candidates"]}
    fam = fams.get((proto, model)) if isinstance(proto, str) and isinstance(model, int) else None
    if fam is None or cl.get("decode_type") != fam["decode_type"]:
        errs.append("climate engine: unknown protocol family")
    lo, hi = cl.get("temp_min"), cl.get("temp_max")
    if not (isinstance(lo, int) and isinstance(hi, int) and cc.PRODUCT_MIN_C <= lo <= hi <= cc.PRODUCT_MAX_C):
        errs.append("climate engine: set-point range must stay within 16-31 C")
    return True


def check_profile(profile: Any) -> Dict[str, Any]:
    """Raises ProfileError when invalid, else returns the profile."""
    errs = validate_profile(profile)
    if errs:
        raise ProfileError(errs)
    return profile


def load_json_schema() -> Dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


SAMPLE_PROFILE: Dict[str, Any] = {
    "schema": 1,
    "id": "lounge_heatpump",
    "name": "Lounge heat pump",
    "room": "lounge",
    "class": "climate",
    "transport": "ir",
    "ir": {"carrier_hz": 38000, "repeat": 1, "aim_variant": 0},
    "buttons": [
        {"key": "power", "label": "Power", "code_kind": "toggle",
         "code": {"proto": "SAMSUNG", "bits": 32, "data": "0xE0E040BF"}},
        {"key": "off", "label": "Off", "code_kind": "discrete_off", "off_verified": True,
         "code": {"raw_b64": rawpack.pack([3400, 1750] + [450, 1300, 450, 420] * 144 + [450]), "raw_edges": 579,
                  "carrier_hz": 38000}},
    ],
    "climate": {"engine": "scenes", "model": "PANASONIC_AC", "modes": ["heat", "cool", "dry", "fan", "auto"],
                "temp": [16, 30], "fan": ["auto", "1", "2", "3"]},
    "safety": {"unattended_on": False, "max_on_min": 0, "verified_on_owner_hw": False},
    "provenance": {"source": "learned", "licence": "owner", "commit": ""},
}

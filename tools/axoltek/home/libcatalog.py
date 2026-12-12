# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Categorised universal-remote library (v2.9.8, platform side).

Turns licence-clean code sources into library SETS grouped by category, ordered NZ-first, each with
per-set provenance and a per-set ship decision. Output feeds libpack.py (device binary) and, at the
firmware stage, the sweep / Find-my-brand menus.

Sources (the source allowlist; nothing else is accepted):
  * "builtin"      codelib.SETS (Axoltek's own compilation, Apache-2.0)
  * "ha-irp"       Home Assistant infrared-protocols tables (MIT), parsed with ast, never executed
  * "flipper-irdb" Flipper-IRDB files CREATED at/after commit 2319685 only (CC0-1.0), per-file verdict
  * "smartir"      community JSON code files (MIT; the project name is never shown), commit recorded
  * "flipper-fw"   Flipper Zero firmware universal tv/audio/projector/ac.ir (GPL-3.0-only; excluded by default in public builds)

Safety rules enforced here (and again by ship_set):
  * classes are LIB_CLASSES only; no heat, limit or security class ever gets a set;
  * "climate_off" (heat pumps / ACs) sets hold ONE key: a source-labelled discrete OFF frame.
    Every ON / mode / temperature frame is dropped at import. A toggle "On_off" is NOT an OFF;
  * fan / purifier sets that mention heating (fan heaters, "hot" modes) are rejected outright;
  * every set carries source, licence, file and commit; unknown sources never ship.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import bundle, codelib, import_flipper, import_haip, import_smartir, ircodes, irdecode, rawpack, schema, txgate

# ---- categories ------------------------------------------------------------------------------
LIB_CLASSES = ("tv", "projector", "av", "stb", "climate_off", "fan", "light", "purifier")
CLASS_LABELS = {"tv": "TV", "projector": "Projector", "av": "Soundbar / AV", "stb": "Set-top box",
                "climate_off": "Heat pump / AC (OFF)", "fan": "Fan", "light": "LED light", "purifier": "Air purifier"}
SHORT_LABELS = {"tv": "TV", "projector": "Projector", "av": "Audio", "stb": "Set-top", "climate_off": "Heat pump",
                "fan": "Fan", "light": "Light", "purifier": "Purifier"}
# library class -> appliance profile / txGate class the device sends with
PROFILE_CLASS = {"tv": "tv", "projector": "projector", "av": "av", "stb": "stb", "climate_off": "climate",
                 "fan": "fan", "light": "light", "purifier": "purifier"}
# v2.9.8: the fan / purifier / light keys are now appended to codelib.KEYS (device key ids, append-only).
EXTRA_KEYS = codelib.EXTRA_KEYS
LIB_KEYS = tuple(codelib.KEYS)
assert LIB_KEYS[-len(EXTRA_KEYS):] == ("speed_up", "speed_down", "fan_low", "fan_mid", "fan_high", "oscillate", "timer",
                                        "mode", "swing", "night", "warmer", "cooler")
KEY_KIND = {"power": "toggle", "power_on": "discrete_on", "power_off": "discrete_off"}
KIND_IDS = codelib.KIND_IDS
# Source priority when two sets carry the same codes (lower = kept).
SOURCE_RANK = {"builtin": 0, "ha-irp": 1, "flipper-irdb": 2, "smartir": 3, "flipper-fw": 4}
OTHER_BRAND = "Other brands"
HEAT_HINT = re.compile(r"heat|hot\b|warm(?!er)|thermo|fire|boost_heat", re.I)

# ---- NZ brand order (most common in NZ homes first; then alphabetical; brand-less last) ---------
_NZ_TV = ("Samsung", "LG", "Sony", "Panasonic", "Philips", "TCL", "Hisense", "Sharp", "Toshiba", "Kogan", "Veon",
          "AWA", "JVC", "Akai", "Vizio", "Hitachi", "Grundig", "Sanyo", "Bush", "Polaroid", "Soniq", "Teac",
          "Changhong", "Xiaomi", "Thomson", "Roku TV", "TCL / Hisense (Roku)")
NZ_ORDER: Dict[str, Tuple[str, ...]] = {
    "tv": _NZ_TV,
    "projector": ("Epson", "BenQ", "Optoma", "Sony", "Panasonic", "ViewSonic", "Acer", "NEC", "Canon", "LG",
                  "Samsung", "Xiaomi", "Wanbo"),
    "av": ("Sony", "Samsung", "LG", "Yamaha", "Denon", "Marantz", "Pioneer", "Onkyo", "Panasonic", "JBL", "Bose",
           "Philips", "Kogan", "Sharp", "TCL", "Hisense", "NAD", "Edifier", "Harman Kardon", "Polk", "Cambridge Audio"),
    "stb": ("Sky", "Freeview", "Humax", "Roku player", "Apple", "Google", "Fetch", "Kogan", "Windows MCE / Kodi",
            "Xiaomi"),
    "climate_off": ("Panasonic", "Mitsubishi Electric", "Daikin", "Fujitsu", "Samsung", "LG", "Toshiba", "Hitachi",
                    "Mitsubishi Heavy", "Midea", "Haier", "Gree", "Carrier", "Kelvinator", "Hisense", "TCL", "Rinnai",
                    "Electrolux", "Sharp", "Hyundai", "Fisher & Paykel", "Mitsubishi"),
    "fan": ("Dyson", "Mistral", "Kambrook", "Goldair", "Heller", "Arlec", "Breville", "Lucci Air", "Mitsubishi",
            "Hunter", "Westinghouse"),
    "light": ("Arlec", "Philips", "Brilliant", "Mercator", "Panasonic", "Osram", "Generic LED"),
    "purifier": ("Philips", "Dyson", "Sharp", "Coway", "Xiaomi", "Breville", "Levoit", "Winix"),
}
_ACRONYMS = {"LG", "JVC", "TCL", "AWA", "NEC", "JBL", "NAD", "AUX", "SEG", "MAG", "SMC", "DCG", "OKI", "ZTE", "RCA",
             "AKAI", "RME", "KIVI"}
BRAND_ALIASES = {
    "lg electronics": "LG", "samsung electronics": "Samsung", "ggeneral electric": "General Electric",
    "grunding": "Grundig", "fossi audio": "Fosi Audio", "fosi_audio": "Fosi Audio", "optoma": "Optoma",
    "continentaledison": "Continental Edison", "seville_classics": "Seville Classics", "mitsubishi_heavy":
    "Mitsubishi Heavy", "akai": "Akai", "kivi": "Kivi", "generic": "Generic LED", "nakamichi": "Nakamichi",
    "toptro": "Toptro", "domo": "Domo", "probreeze": "ProBreeze", "general_electric": "General Electric",
    "hotels": "Hotel TV",
}


def norm_brand(raw: str) -> str:
    s = str(raw or "").strip().replace("_", " ")
    if not s:
        return ""
    low = s.lower()
    if low in BRAND_ALIASES or low.replace(" ", "_") in BRAND_ALIASES:
        return BRAND_ALIASES.get(low) or BRAND_ALIASES[low.replace(" ", "_")]
    if s.upper() in _ACRONYMS:
        return s.upper() if s.upper() not in ("AKAI", "KIVI") else s.title()
    if s.isupper() and len(s) > 3:
        return s.title()
    return s[0].upper() + s[1:]


def brand_rank(cls: str, brand: str) -> Tuple[int, str]:
    order = NZ_ORDER.get(cls, ())
    if brand == OTHER_BRAND or not brand:
        return (2, "")
    for i, b in enumerate(order):
        if b.lower() == brand.lower():
            return (0, "%03d" % i)
    return (1, brand.lower())


# ---- key names ---------------------------------------------------------------------------------
_KEYMAP = {
    "power": "power", "power_toggle": "power", "pwr": "power", "on_off": "power", "onoff": "power",
    "standby": "power", "toggle": "power", "power_on_off": "power",
    "on": "power_on", "power_on": "power_on", "poweron": "power_on",
    "off": "power_off", "power_off": "power_off", "poweroff": "power_off",
    "vol_up": "vol_up", "volup": "vol_up", "volume_up": "vol_up", "volumeup": "vol_up", "vol": "vol_up",
    "vol_dn": "vol_down", "vol_down": "vol_down", "voldown": "vol_down", "volume_down": "vol_down",
    "volumedown": "vol_down", "mute": "mute", "volume_mute": "mute",
    "input": "input", "source": "input", "sources": "input", "src": "input", "input_source": "input",
    "ch_next": "ch_up", "ch_up": "ch_up", "chup": "ch_up", "channel_up": "ch_up", "nextchannel": "ch_up",
    "ch_prev": "ch_down", "ch_dn": "ch_down", "ch_down": "ch_down", "chdown": "ch_down", "channel_down": "ch_down",
    "previouschannel": "ch_down",
    "up": "up", "nav_up": "up", "navup": "up", "down": "down", "nav_down": "down", "navdown": "down",
    "left": "left", "nav_left": "left", "right": "right", "nav_right": "right",
    "ok": "ok", "enter": "ok", "select": "ok", "back": "back", "return": "back", "menu": "menu", "home": "home",
    "play": "play", "pause": "pause", "stop": "stop", "play_pause": "play", "rewind": "rewind", "rew": "rewind",
    "fast_forward": "ffwd", "ffwd": "ffwd", "ff": "ffwd", "record": "record", "rec": "record", "info": "info",
    "guide": "guide", "epg": "guide", "exit": "exit", "sound_mode": "sound_mode",
    "brightness_up": "bright_up", "bright_up": "bright_up", "brighten": "bright_up", "brightup": "bright_up",
    "brightness_down": "bright_down", "bright_down": "bright_down", "dim": "bright_down", "brightdown": "bright_down",
    "red": "red", "green": "green", "blue": "blue", "white": "white",
    "speed_up": "speed_up", "fan_up": "speed_up", "fanpower": "speed_up", "speed_down": "speed_down",
    "fan_down": "speed_down", "low": "fan_low", "medium": "fan_mid", "mid": "fan_mid", "high": "fan_high",
    "oscillate": "oscillate", "oscillation": "oscillate", "swing": "swing", "timer": "timer", "mode": "mode",
    "night": "night", "night_mode": "night", "warmer": "warmer", "colder": "cooler", "cooler": "cooler",
    "speed": "speed_up", "fanpower_up": "speed_up", "fanpower_down": "speed_down", "fan_speed": "speed_up",
}
for _n in range(10):
    _KEYMAP[str(_n)] = _KEYMAP["num_%d" % _n] = _KEYMAP["key_%d" % _n] = "num_%d" % _n


def lib_key(name: str) -> Optional[str]:
    k = re.sub(r"[^a-z0-9+\-]+", "_", str(name).strip().lower()).strip("_")
    k = k.replace("+", "_up").replace("-", "_down").strip("_")
    return _KEYMAP.get(k) or _KEYMAP.get(k.replace("_", ""))


# ---- codes -------------------------------------------------------------------------------------
def edges_code(edges: List[int], carrier: int, cls: str) -> Dict:
    """Decoded {"proto","bits","data"} when the timings re-synthesise exactly, else packed raw."""
    edges = ircodes.normalize_raw(edges)
    if not edges:
        raise ircodes.CodeError("empty raw code")
    dec = irdecode.decode(edges)
    if dec:
        return {"proto": dec[0], "bits": dec[1], "data": dec[2]}
    limit = schema.MAX_EDGES_CLIMATE if cls == "climate_off" else schema.MAX_EDGES_OTHER
    if len(edges) > limit:
        raise ircodes.CodeError(f"raw code has {len(edges)} edges (limit {limit})")
    c = max(schema.CARRIER_MIN_HZ, min(schema.CARRIER_MAX_HZ, int(carrier or 38000)))
    return {"raw": edges, "carrier": c}


def code_key(code: Dict) -> Tuple:
    if "raw" in code:
        return ("RAW", code["carrier"] // 1000, tuple(code["raw"]))
    return (code["proto"], code["bits"], code["data"])


def is_raw(code: Dict) -> bool:
    return "raw" in code


# ---- sets --------------------------------------------------------------------------------------
def _slug(s: str, n: int) -> str:
    return (re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_") or "x")[:n].strip("_")


def pick_test(cls: str, keys: Dict[str, Dict]) -> Optional[str]:
    if cls == "climate_off":
        return "power_off" if "power_off" in keys else None
    order = (("home", "info", "menu", "power") if cls == "stb" else
             ("power_on", "power", "power_off") if cls == "light" else ("power", "power_on", "power_off"))
    for k in order:
        if k in keys:
            return k
    return None


def make_set(cls: str, brand: str, model: str, keys: Dict[str, Dict], prov: Dict, raw_names: Iterable[str] = ()) -> Dict:
    brand = norm_brand(brand) or OTHER_BRAND
    model = re.sub(r"\s+", " ", str(model or "")).strip()
    label = (brand if brand != OTHER_BRAND else SHORT_LABELS[cls]) + (" " + model if model else "")
    if cls == "climate_off":
        keys = {k: v for k, v in keys.items() if k == "power_off"}   # OFF-only, always
    ordered = {k: keys[k] for k in LIB_KEYS if k in keys}
    return {"id": "", "cls": cls, "brand": brand, "model": model, "label": label[:27].rstrip(),
            "keys": ordered, "test": pick_test(cls, ordered), "prov": dict(prov),
            "raw_names": sorted(set(str(n) for n in raw_names))[:80]}


def ship_set(s: Dict, exclude_licences: Iterable[str] = bundle.DEFAULT_EXCLUDED_LICENCES) -> Tuple[bool, str]:
    """Per-set ship decision: licence allowlist (bundle.ship_decision rules) + R1 safety rules."""
    excluded = set(exclude_licences or ())
    prov = s.get("prov") or {}
    src = prov.get("source")
    if src not in SOURCE_RANK:
        return False, f"source '{src}' is not a library source (allowlist)"
    if src not in bundle.SOURCE_LICENCES:
        return False, f"source '{src}' is not shippable"
    expected_lic = bundle.SOURCE_LICENCES[src]
    if expected_lic in excluded or prov.get("licence") in excluded:
        return False, f"licence '{expected_lic}' is excluded from public builds"
    if src != "builtin":
        if prov.get("licence") != expected_lic:
            return False, f"licence '{prov.get('licence')}' does not match source '{src}'"
        if not prov.get("file") or not re.fullmatch(r"[0-9a-f]{7,40}", str(prov.get("commit", ""))):
            return False, "third-party set without file + commit provenance"
    if src == "flipper-irdb" and prov.get("cc0_verified") is not True:
        return False, "Flipper-IRDB file not verified as created at/after commit 2319685"
    cls = s.get("cls")
    if cls not in LIB_CLASSES:
        return False, f"class '{cls}' is not a library class"
    pc = PROFILE_CLASS[cls]
    if pc in txgate.HEAT_CLASSES + txgate.LIMIT_CLASSES + txgate.BANNED_CLASSES:
        return False, "heat / limit / security class"
    if cls in ("fan", "purifier") and any(HEAT_HINT.search(n) for n in s.get("raw_names", ())):
        return False, "fan / purifier with a heating function (G-HEAT): not in the library"
    if not s.get("keys"):
        return False, "no usable keys"
    if cls == "climate_off":
        if set(s["keys"]) != {"power_off"}:
            return False, "climate set must hold exactly one discrete OFF key"
    if not s.get("test"):
        return False, "no power / test key for the sweep"
    if len(s.get("label", "")) > 27:
        return False, "label longer than one device line"
    for k, c in s["keys"].items():
        if k not in LIB_KEYS:
            return False, f"unknown key '{k}'"
        if is_raw(c):
            lim = schema.MAX_EDGES_CLIMATE if cls == "climate_off" else schema.MAX_EDGES_OTHER
            if not 1 <= len(c["raw"]) <= lim:
                return False, f"raw key '{k}' has {len(c['raw'])} edges"
        elif not ircodes.bits_ok(c["proto"], c["bits"]):
            return False, f"key '{k}': bad protocol / bits"
    return True, prov.get("licence", "") or "Apache-2.0"


def provenance(source: str, file: str, commit: str, **extra) -> Dict:
    p = {"source": source, "licence": bundle.SOURCE_LICENCES.get(source, "unknown"), "file": str(file)[:200],
         "commit": str(commit or "").lower()}
    p.update({k: v for k, v in extra.items() if v is not None and v != ""})
    return p


# ---- converters --------------------------------------------------------------------------------
def _flipper_code(e: Dict, cls: str) -> Dict:
    typ = e.get("type")
    if typ == "parsed":
        c = ircodes.flipper_to_code(e.get("protocol", ""), import_flipper._le_bytes(e.get("address", ""), "address"),
                                    import_flipper._le_bytes(e.get("command", ""), "command"))
        return {"proto": c["proto"], "bits": c["bits"], "data": int(c["data"], 16)}
    if typ == "raw":
        data = [int(x) for x in e.get("data", "").split()]
        return edges_code(data, int(float(e.get("frequency", "38000"))), cls)
    raise ValueError(f"unknown type '{typ}'")


def from_flipper_file(text: str, cls: str, brand: str, model: str, prov: Dict, stats: Optional[Dict] = None) -> List[Dict]:
    """A Flipper-IRDB remote file -> one set (unmappable keys are dropped, counted in stats)."""
    entries = import_flipper.parse_entries(text)
    keys: Dict[str, Dict] = {}
    for e in entries:
        k = lib_key(e.get("name", ""))
        if not k or k in keys:
            _bump(stats, "keys_unmapped" if not k else "keys_duplicate")
            continue
        try:
            keys[k] = _flipper_code(e, cls)
        except (ValueError, ircodes.CodeError, rawpack.RawPackError):
            _bump(stats, "keys_undecodable")
    return [make_set(cls, brand, model, keys, prov, [e.get("name", "") for e in entries])]


def from_flipper_universal(text: str, cls: str, prov: Dict, stats: Optional[Dict] = None) -> List[Dict]:
    """Flipper firmware tv/audio/projector/ac.ir: a brand-less list; a new remote starts whenever a
    key name repeats. ac.ir keeps ONLY the "Off" frames (climate_off)."""
    entries = import_flipper.parse_entries(text)
    groups: List[List[Dict]] = []
    for e in entries:
        if not groups or any(x.get("name") == e.get("name") for x in groups[-1]):
            groups.append([])
        groups[-1].append(e)
    out = []
    for n, g in enumerate(groups, 1):
        keys: Dict[str, Dict] = {}
        for e in g:
            k = lib_key(e.get("name", ""))
            if cls == "climate_off" and k != "power_off":
                _bump(stats, "climate_non_off_dropped")
                continue
            if not k or k in keys:
                _bump(stats, "keys_unmapped")
                continue
            try:
                keys[k] = _flipper_code(e, cls)
            except (ValueError, ircodes.CodeError, rawpack.RawPackError):
                _bump(stats, "keys_undecodable")
        if keys:
            out.append(make_set(cls, "", "code %d" % n, keys, dict(prov, group=n), [e.get("name", "") for e in g]))
    return out


_SMARTIR_AV = {"yamaha", "onkyo", "denon", "pioneer", "jbl", "edifier", "kanto", "cambridge audio", "andersson",
               "rme", "dialog", "logitech", "marantz", "bose", "harman kardon", "nad", "polk", "sonos"}
_SMARTIR_PROJ = {"optoma", "epson", "benq", "viewsonic", "acer"}
_SMARTIR_STB = {"sky", "pace", "zte", "xiaomi", "humax", "roku", "apple"}


def smartir_media_class(manufacturer: str) -> str:
    m = str(manufacturer or "").strip().lower()
    return "av" if m in _SMARTIR_AV else "projector" if m in _SMARTIR_PROJ else "stb" if m in _SMARTIR_STB else "tv"


def _smartir_edges(code, enc: str) -> Tuple[List[int], int]:
    if enc != "raw" and not isinstance(code, str):
        raise ircodes.CodeError("code is not a string")
    if enc == "pronto":
        return ircodes.pronto_to_edges(code)
    if enc == "raw":                                   # ESPHome-style signed list (as JSON text or list)
        lst = json.loads(code) if isinstance(code, str) else code
        if not isinstance(lst, list) or not all(isinstance(x, (int, float)) for x in lst):
            raise ircodes.CodeError("not a timing list")
        return [int(abs(x)) for x in lst], 38000
    return import_smartir.broadlink_to_edges(code), 38000


def from_smartir(doc: Dict, cls_dir: str, prov: Dict, stats: Optional[Dict] = None) -> List[Dict]:
    if not isinstance(doc, dict) or not isinstance(doc.get("commands"), dict):
        raise ValueError("no commands object")
    enc = str(doc.get("commandsEncoding", "Base64")).lower()
    ctrl = str(doc.get("supportedController", "Broadlink")).lower()
    if enc == "raw" and ctrl != "esphome":
        raise ValueError(f"{ctrl} raw encoding is not supported")
    if enc not in ("base64", "pronto", "raw"):
        raise ValueError(f"encoding '{enc}' not supported")
    cmds = doc["commands"]
    cls = {"climate": "climate_off", "fan": "fan", "light": "light"}.get(cls_dir) or smartir_media_class(doc.get("manufacturer"))
    names: List[str] = []
    flat: Dict[str, object] = {}
    for k, v in cmds.items():
        if isinstance(v, dict):
            for k2, v2 in v.items():
                names.append(f"{k}_{k2}")
                if cls == "fan" and k == "default" and isinstance(v2, str):
                    flat.setdefault(str(k2), v2)
        else:
            names.append(str(k))
            flat[str(k)] = v
    if cls == "climate_off":
        # OFF-only. When the file's "on" frame is the same as its "off" frame, "off" is a TOGGLE: no set.
        same = isinstance(cmds.get("on"), str) and cmds.get("on") == cmds.get("off")
        flat = {"off": flat["off"]} if isinstance(flat.get("off"), str) and not same else {}
    keys: Dict[str, Dict] = {}
    for name, code in flat.items():
        k = lib_key(name)
        if not k or k in keys:
            _bump(stats, "keys_unmapped")
            continue
        try:
            edges, carrier = _smartir_edges(code, enc)
            keys[k] = edges_code(edges, carrier, cls)
        except (ValueError, ircodes.CodeError, rawpack.RawPackError):
            _bump(stats, "keys_undecodable")
    if "power_on" in keys and "power_off" in keys and code_key(keys["power_on"]) == code_key(keys["power_off"]):
        keys["power"] = keys.pop("power_on")            # same frame for on and off = a toggle, not discrete
        keys.pop("power_off")
        if cls == "climate_off":
            keys = {}
    models = doc.get("supportedModels") or []
    model = str(models[0]) if models else ""
    return [make_set(cls, doc.get("manufacturer", ""), model, keys, prov, names)]


# Home Assistant infrared-protocols: file -> (class, brand). Anything not listed is not imported
# (heater fans, cooking hoods, bidets, game consoles, DVD players, state-building climate encoders).
HAIP_FILES = {
    "codes/samsung/tv.py": ("tv", "Samsung"), "codes/lg/tv.py": ("tv", "LG"), "codes/sony/tv.py": ("tv", "Sony"),
    "codes/philips/tv.py": ("tv", "Philips"), "codes/sharp/aquos_tv.py": ("tv", "Sharp"),
    "codes/vizio/tv.py": ("tv", "Vizio"), "codes/croma/tv.py": ("tv", "Croma"),
    "codes/lg/home_theater.py": ("av", "LG"), "codes/marantz/audio.py": ("av", "Marantz"),
    "codes/nad/amplifier.py": ("av", "NAD"), "codes/nad/tuner.py": ("av", "NAD"),
    "codes/persang/speaker.py": ("av", "Persang"),
    "codes/silvercrest/fan.py": ("fan", "Silvercrest"), "codes/dyson/cool.py": ("fan", "Dyson"),
    "codes/generic/e27_fan_light.py": ("fan", "Generic"),
    "codes/osram/light.py": ("light", "Osram"), "codes/panasonic/ceiling_light.py": ("light", "Panasonic"),
}
HAIP_EDIFIER_DIR = "codes/edifier/"
HAIP_LED_DIR = "codes/generic/led/"
HAIP_NAMES = {"volume_up": "vol_up", "volume_down": "vol_down", "channel_up": "ch_up", "channel_down": "ch_down",
              "nav_up": "up", "nav_down": "down", "nav_left": "left", "nav_right": "right", "source": "input",
              "brightness_up": "bright_up", "brightness_down": "bright_down", "fast_forward": "ffwd",
              "return": "back", "settings": "menu", "standby": "power"}


def haip_class(relpath: str) -> Optional[Tuple[str, str]]:
    rp = relpath.replace("\\", "/")
    rp = rp[rp.index("codes/"):] if "codes/" in rp else rp
    if rp in HAIP_FILES:
        return HAIP_FILES[rp]
    if rp.startswith(HAIP_EDIFIER_DIR) and not rp.endswith(("models.py", "__init__.py")):
        return ("av", "Edifier")
    if rp.startswith(HAIP_LED_DIR) and not rp.endswith(("base.py", "__init__.py")):
        return ("light", "Generic LED")
    return None


def from_haip(text: str, relpath: str, prov: Dict, stats: Optional[Dict] = None) -> List[Dict]:
    cb = haip_class(relpath)
    if cb is None:
        return []
    cls, brand = cb
    tables, warns = import_haip.parse_source(text)
    for _ in warns:
        _bump(stats, "haip_tables_skipped")
    out = []
    stem = relpath.replace("\\", "/").rsplit("/", 1)[-1][:-3]
    for t in tables:
        keys: Dict[str, Dict] = {}
        names = list(t["codes"])
        for name, (p, b, d) in t["codes"].items():
            k = HAIP_NAMES.get(name.lower()) or lib_key(name)
            if not k or k in keys:
                _bump(stats, "keys_unmapped")
                continue
            keys[k] = {"proto": p, "bits": b, "data": d}
        model = "" if stem in ("tv", "light", "fan") else stem.replace("_", " ").upper() if brand == "Edifier" else stem.replace("_", " ")
        out.append(make_set(cls, brand, model, keys, dict(prov, table=t["enum"]), names))
    return out


# Heat-pump OFF frames that HA keeps as fixed constants (protocol facts; MIT source file recorded).
def coolix_edges(word: int) -> List[int]:
    """Coolix (Midea-family) frame pair: 4480/4480 header, 3 bytes each followed by its inverse,
    560 us marks, 560 / 1680 us spaces, 5600 us between the two copies."""
    out: List[int] = []
    for rep in range(2):
        if rep:
            out.append(5600)
        out += [4480, 4480]
        for byte in word.to_bytes(3, "big"):
            for bv in (byte, byte ^ 0xFF):
                for i in range(7, -1, -1):
                    out += [560, 1680 if (bv >> i) & 1 else 560]
        out.append(560)
    return out


def haip_climate_off(files: Dict[str, str], commit: str) -> List[Dict]:
    """{relpath: text} of commands/lg_ac.py and codes/coolix/climate.py -> climate_off sets, taking
    the OFF constants from the files (ast, not executed) so a change upstream changes the data."""
    out = []
    lg = files.get("infrared_protocols/commands/lg_ac.py")
    if lg:
        v = import_haip._module_consts(ast.parse(lg)).get("_OFF_FRAME")
        if isinstance(v, int) and 0 <= v < (1 << 28):
            out.append(make_set("climate_off", "LG", "heat pump (LG)", {"power_off": {"proto": "LG28", "bits": 28,
                                "data": v}}, provenance("ha-irp", "infrared_protocols/commands/lg_ac.py", commit,
                                                        table="_OFF_FRAME"), ["off"]))
    cx = files.get("infrared_protocols/codes/coolix/climate.py")
    if cx:
        tree = ast.parse(cx)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for st in node.body:
                    if (isinstance(st, ast.Assign) and len(st.targets) == 1
                            and getattr(st.targets[0], "id", "") == "POWER_OFF"):
                        v = import_haip._int_const(st.value, {})
                        if isinstance(v, int) and 0 <= v < (1 << 24):
                            out.append(make_set("climate_off", "Midea", "Coolix family", {"power_off": {
                                "raw": coolix_edges(v), "carrier": 38000}}, provenance(
                                "ha-irp", "infrared_protocols/codes/coolix/climate.py", commit, table="POWER_OFF"),
                                ["off"]))
    return out


def from_builtin() -> List[Dict]:
    out = []
    for s in codelib.SETS:
        keys = {}
        for k, cmd in s["keys"].items():
            p, b, d = ircodes.encode(s["proto"], s["address"], cmd)
            keys[k] = {"proto": p, "bits": b, "data": d}
        ls = make_set(s["cls"], s["brand"], "", keys, {"source": "builtin", "licence": "Apache-2.0",
                                                         "file": "tools/axoltek/home/codelib.py", "set": s["id"]})
        ls["label"], ls["test"], ls["id"] = s["label"], s["test"], s["id"]
        out.append(ls)
    return out


# ---- catalogue ---------------------------------------------------------------------------------
def _bump(stats: Optional[Dict], k: str, n: int = 1) -> None:
    if stats is not None:
        stats[k] = stats.get(k, 0) + n


def build(sets: List[Dict], stats: Optional[Dict] = None,
          exclude_licences: Iterable[str] = bundle.DEFAULT_EXCLUDED_LICENCES) -> Tuple[List[Dict], List[Dict]]:
    """-> (shipped sets in device order, excluded [{label, source, file, reason}]). Applies the per-set
    ship decision, drops exact duplicates (better source wins) and brand-less sets that add no new
    code, orders by class -> NZ brand order -> source rank, and assigns stable ids."""
    excluded: List[Dict] = []
    ok: List[Dict] = []
    for s in sets:
        good, why = ship_set(s, exclude_licences=exclude_licences)
        if good:
            ok.append(s)
        else:
            excluded.append({"label": s.get("label"), "cls": s.get("cls"), "source": (s.get("prov") or {}).get("source"),
                             "file": (s.get("prov") or {}).get("file"), "reason": why})
    ok.sort(key=lambda s: (LIB_CLASSES.index(s["cls"]), brand_rank(s["cls"], s["brand"]),
                           SOURCE_RANK[s["prov"]["source"]], s["prov"].get("file", ""), s["prov"].get("group", 0)))
    seen_sets, seen_codes, out = set(), {}, []
    for s in ok:
        sig = (s["cls"], s["brand"].lower(), tuple((k, code_key(c)) for k, c in s["keys"].items()))
        if sig in seen_sets:
            _bump(stats, "dup_sets_dropped")
            continue
        codes = seen_codes.setdefault(s["cls"], set())
        mine = {code_key(c) for c in s["keys"].values()}
        if s["brand"] == OTHER_BRAND and mine <= codes:
            _bump(stats, "brandless_redundant_dropped")
            continue
        seen_sets.add(sig)
        codes |= mine
        out.append(s)
    ids = set()
    for s in out:
        if not s["id"]:
            base = "%s_%s_%s" % ({"ha-irp": "ha", "flipper-irdb": "fi", "smartir": "sm", "flipper-fw": "ff"}.get(
                s["prov"]["source"], "x"), _slug(s["brand"], 10), _slug(s["model"] or s["cls"], 14))
            sid, n = base[:32], 2
            while sid in ids:
                sid = "%s_%d" % (base[:29], n)
                n += 1
            s["id"] = sid
        ids.add(s["id"])
    return out, excluded


def sweep(sets: List[Dict], cls: str) -> List[Dict]:
    """The power sweep of a class in device order: one step per DISTINCT test code (first set wins),
    climate uses the OFF key only."""
    out, seen = [], set()
    for s in sets:
        if s["cls"] != cls or not s.get("test"):
            continue
        if cls == "climate_off" and s["test"] != "power_off":
            continue
        ck = code_key(s["keys"][s["test"]])
        if ck in seen:
            continue
        seen.add(ck)
        out.append({"id": s["id"], "brand": s["brand"], "label": s["label"], "key": s["test"]})
    return out


def stats_of(sets: List[Dict]) -> Dict:
    per_cls: Dict[str, Dict] = {}
    for s in sets:
        c = per_cls.setdefault(s["cls"], {"sets": 0, "keys": 0, "decoded": 0, "raw": 0, "raw_edges": 0, "brands": {},
                                          "sources": {}, "sweep_steps": 0})
        c["sets"] += 1
        c["brands"][s["brand"]] = c["brands"].get(s["brand"], 0) + 1
        c["sources"][s["prov"]["source"]] = c["sources"].get(s["prov"]["source"], 0) + 1
        for code in s["keys"].values():
            c["keys"] += 1
            if is_raw(code):
                c["raw"] += 1
                c["raw_edges"] += len(code["raw"])
            else:
                c["decoded"] += 1
    for cls in per_cls:
        per_cls[cls]["sweep_steps"] = len(sweep(sets, cls))
    return per_cls


# v2.9.8 review: the label a source carries in the human-readable NOTICE and its LICENSES/ file name.
# The machine provenance id stays (appliance_profile.schema.json enum since A0, firmware validator,
# saved profiles); the MIT community tables are never shown under their upstream project name.
NOTICE_LABEL = {"smartir": "mit-community"}


def notice_label(src: str) -> str:
    return NOTICE_LABEL.get(src, src)


def license_file(src: str) -> str:
    return f"{notice_label(src)}.txt"


# Opt-in copyleft sources: a build that ships any of their sets must bundle the FULL licence text
# (LICENSES/<license_file>) and the text must be the licence named here. Fail closed otherwise.
# The markers must all appear, in this order, in the whitespace-normalised text (header, the start and the
# end of the terms, and section titles from the middle and the end), and the text must be at least
# COPYLEFT_LICENCE_MIN_CHARS long, so a header-plus-URL stub is refused. Whitespace-tolerant on purpose:
# the FSF text circulates with tab and line-wrap variations, so a single SHA-256 pin would reject real copies.
COPYLEFT_LICENCE_MARKERS: Dict[str, Tuple[str, ...]] = {
    "GPL-3.0-only": (
        "GNU GENERAL PUBLIC LICENSE",
        "Version 3, 29 June 2007",
        "TERMS AND CONDITIONS",
        "0. Definitions.",
        "6. Conveying Non-Source Forms.",
        "15. Disclaimer of Warranty.",
        "16. Limitation of Liability.",
        "END OF TERMS AND CONDITIONS",
    ),
}
# The GPL-3.0 text is ~35,000 characters (~32,000 after whitespace normalisation).
COPYLEFT_LICENCE_MIN_CHARS: Dict[str, int] = {"GPL-3.0-only": 30000}


def _markers_in_order(text: str, markers: Tuple[str, ...]) -> bool:
    pos = 0
    for m in markers:
        i = text.find(m, pos)
        if i < 0:
            return False
        pos = i + len(m)
    return True


def licence_text_errors(sets: List[Dict], licenses_dir: Path) -> List[str]:
    """Release check (empty = OK): every third-party source in ``sets`` has its licence text in
    ``licenses_dir``; a GPL-3.0-only source (opt-in ``flipper-fw``) must carry a real GPL-3.0 text.
    The NOTICE cites LICENSES/<file>, so a build without that file must not ship."""
    errs: List[str] = []
    seen: Dict[str, str] = {}
    for s in sets:
        p = s.get("prov") or {}
        src = p.get("source", "")
        if src and src != "builtin" and src not in seen:
            seen[src] = p.get("licence") or bundle.SOURCE_LICENCES.get(src, "")
    for src, lic in sorted(seen.items()):
        f = Path(licenses_dir) / license_file(src)
        if not f.is_file():
            errs.append(f"source {src}: LICENSES/{f.name} missing (licence text must be bundled)")
            continue
        lic_id = lic if lic in COPYLEFT_LICENCE_MARKERS else bundle.SOURCE_LICENCES.get(src, "")
        markers = COPYLEFT_LICENCE_MARKERS.get(lic_id)
        if markers:
            try:
                text = " ".join(f.read_text(encoding="utf-8", errors="replace").split())
            except OSError:
                text = ""
            if (len(text) < COPYLEFT_LICENCE_MIN_CHARS.get(lic_id, 0)
                    or not _markers_in_order(text, markers)):
                errs.append(f"source {src}: LICENSES/{f.name} is not the full {lic_id} licence text")
    return errs


def notices(sets: List[Dict]) -> str:
    srcs = []
    for s in sets:
        src = s["prov"]["source"]
        if src not in srcs:
            srcs.append(src)
    parts = ["Axoltek universal remote library: third-party notices", ""]
    for src in sorted(srcs, key=lambda x: SOURCE_RANK.get(x, 9)):
        n = bundle.notice_for_source(src, include_opt_in=True)
        if n:
            parts += [f"[{notice_label(src)}] {n}", ""]
    lic = {"flipper-fw": "GPL-3.0-only (full text: LICENSES/flipper-fw.txt; corresponding source: the Flipper Zero "
                         "firmware repository at the commit listed in PROVENANCE.csv)",
           "flipper-irdb": "CC0-1.0 (LICENSES/flipper-irdb.txt)", "smartir": "MIT (LICENSES/mit-community.txt)",
           "ha-irp": "MIT (LICENSES/ha-irp.txt)"}
    for src in sorted(srcs, key=lambda x: SOURCE_RANK.get(x, 9)):
        if src in lic:
            parts.append(f"Licence text for [{notice_label(src)}]: {lic[src]}")
    parts.append("")
    return "\n".join(parts)


def provenance_csv(sets: List[Dict], excluded: List[Dict]) -> str:
    rows = ["id,class,brand,label,source,licence,file,commit,extra,shipped,reason"]

    def q(v) -> str:
        v = str(v if v is not None else "")
        return '"' + v.replace('"', '""') + '"' if any(ch in v for ch in ',"\n') else v

    for s in sets:
        p = s["prov"]
        extra = ";".join(f"{k}={p[k]}" for k in sorted(p) if k not in ("source", "licence", "file", "commit"))
        rows.append(",".join(q(x) for x in (s["id"], s["cls"], s["brand"], s["label"], p["source"], p.get("licence"),
                                            p.get("file"), p.get("commit"), extra, "yes", "")))
    for e in excluded:
        rows.append(",".join(q(x) for x in ("", e.get("cls"), "", e.get("label"), e.get("source"), "", e.get("file"),
                                            "", "", "no", e.get("reason"))))
    return "\n".join(rows) + "\n"


def to_json(sets: List[Dict]) -> List[Dict]:
    """JSON-safe catalogue (raw codes as rawpack base64, data as hex)."""
    out = []
    for s in sets:
        keys = {}
        for k, c in s["keys"].items():
            if is_raw(c):
                keys[k] = {"raw_b64": rawpack.pack(c["raw"]), "raw_edges": len(c["raw"]), "carrier_hz": c["carrier"],
                           "code_kind": KEY_KIND.get(k, "other")}
            else:
                keys[k] = {"proto": c["proto"], "bits": c["bits"], "data": "0x%X" % c["data"],
                           "code_kind": KEY_KIND.get(k, "other")}
        out.append({"id": s["id"], "class": s["cls"], "profile_class": PROFILE_CLASS[s["cls"]], "brand": s["brand"],
                    "model": s["model"], "label": s["label"], "test": s["test"], "keys": keys, "provenance": s["prov"]})
    return out

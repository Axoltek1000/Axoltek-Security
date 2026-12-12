# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Community climate / device JSON importer with Broadlink base64 codes.
Licence: the source files are MIT; their project name must not be used for
derivatives, so it never appears in profile names or notices (provenance id "smartir" only).

Format: {"manufacturer", "supportedModels", "commandsEncoding": "Base64" | "Broadlink" | "Pronto",
"commands": {...}} where commands nest by mode / fan / temperature ({"off": code, "heat": {"auto":
{"21": code}}}). Each leaf becomes one button (key = the path, e.g. heat_auto_21), at most 64 per
profile (further profiles are split). Climate profiles are capture/replay data only (learning only).

Broadlink IR packet: 0x26, repeat, length (LE16), then durations in units of 269/8192 ms
(~32.84 us), one byte each or 0x00 + big-endian 16-bit; ends with 0x0D 0x05.
"""
from __future__ import annotations

import base64
import binascii
import json
from typing import Dict, List, Tuple

from . import import_common as ic
from . import ircodes, rawpack

BROADLINK_TICK_US = 269.0 * 1000.0 / 8192.0


def broadlink_to_edges(b64: str) -> List[int]:
    try:
        pkt = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise ircodes.CodeError("not base64")
    if len(pkt) < 6 or pkt[0] != 0x26:
        raise ircodes.CodeError("not a Broadlink IR packet")
    length = pkt[2] | (pkt[3] << 8)
    body = pkt[4:4 + length]
    if len(body) < length:
        raise ircodes.CodeError("Broadlink packet shorter than its length field")
    # v2.9.8 R1: real captures pad the packet with 0x00 after the 0x0D 0x05 terminator (and the length
    # field often covers that padding). A trailing 0x00 can never start a valid long duration (it
    # needs two more bytes), so trailing zeros are padding.
    body = body.rstrip(b"\x00")
    # "... 00 0D 05" is the common trailing long GAP (0x0D05 ticks ~ 109 ms), not a terminator.
    if body[-2:] == bytes([0x0D, 0x05]) and not (len(body) >= 3 and body[-3] == 0):
        body = body[:-2]                         # terminator
    edges: List[int] = []
    i = 0
    while i < len(body):
        v = body[i]
        i += 1
        if v == 0:
            if i + 2 > len(body):
                raise ircodes.CodeError("truncated Broadlink duration")
            v = (body[i] << 8) | body[i + 1]
            i += 2
        edges.append(int(round(v * BROADLINK_TICK_US)))
        if len(edges) > 4096:
            raise ircodes.CodeError("Broadlink code too long")
    if len(edges) % 2 == 0 and edges and edges[-1] >= 5000:
        edges = edges[:-1]                       # the trailing inter-frame gap is not part of the frame
    if not edges:
        raise ircodes.CodeError("empty Broadlink code")
    return ircodes.normalize_raw(edges)


def edges_to_broadlink(edges: List[int]) -> str:
    body = bytearray()
    for e in list(edges) + [100000]:
        v = max(1, int(round(e / BROADLINK_TICK_US)))
        if v < 256:
            body.append(v)
        else:
            body += bytes([0, (v >> 8) & 0xFF, v & 0xFF])
    body += bytes([0x0D, 0x05])
    return base64.b64encode(bytes([0x26, 0, len(body) & 0xFF, len(body) >> 8]) + bytes(body)).decode()


def _leaves(node, path: Tuple[str, ...] = ()):
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _leaves(v, path + (str(k),))


def parse(text: str, cls: str, name: str, room: str = "") -> ic.ImportResult:
    text = ic.check_size(text)
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise ic.ImportError_("not JSON")
    if not isinstance(doc, dict) or not isinstance(doc.get("commands"), dict):
        raise ic.ImportError_("JSON has no 'commands' object")
    enc = str(doc.get("commandsEncoding", "Base64")).lower()
    if enc not in ("base64", "broadlink", "pronto"):
        raise ic.ImportError_(f"commandsEncoding '{enc}' is not supported")
    res = ic.ImportResult()
    seen: Dict[str, int] = {}
    buttons = []
    for path, code_text in _leaves(doc["commands"]):
        key_name = "_".join(path) or "code"
        try:
            if enc == "pronto":
                edges, carrier = ircodes.pronto_to_edges(code_text)
            else:
                edges, carrier = broadlink_to_edges(code_text), 38000
            code = ic.raw_code(edges, carrier, cls)
        except (ValueError, ircodes.CodeError, rawpack.RawPackError) as ex:
            res.warnings.append(f"{key_name[:30]}: {ex}")
            res.skipped += 1
            continue
        key = ic.unique_key(key_name, seen)
        buttons.append({"key": key, "label": ic.label(" ".join(path)), "code_kind": ic.kind_for(key), "code": code})
    title = name or " ".join(str(x) for x in (doc.get("manufacturer", ""), (doc.get("supportedModels") or [""])[0]))
    ic.build_profiles(title.strip() or "Imported", cls, buttons, ic.provenance("smartir"), res, room)
    return res

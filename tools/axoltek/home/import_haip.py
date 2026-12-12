# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Home Assistant ``infrared-protocols`` code tables -> library key codes (v2.9.8).

The upstream package (MIT) keeps each remote as a Python ``IntEnum`` of command values plus a
``to_command`` method naming the protocol and address. The files are NEVER imported or executed:
this module parses them with ``ast`` (syntax tree only) and accepts nothing but the plain shape

    class XCode(IntEnum):
        POWER = 0x02 ...
        def to_command(self, ...):
            return NECCommand(address=<int literal or module constant>, command=self.value, ...)

for NEC / Samsung32 / Sony / RC5 / RC6 / Pioneer commands. Every other shape (state-building climate
encoders, byte payloads, computed values, preambles, subfunctions) is skipped and counted, so a
change upstream can only make the importer take FEWER codes, never run code.
"""
from __future__ import annotations

import ast
from typing import Dict, List, Optional, Tuple

from . import ircodes

MAX_SOURCE_BYTES = 256 * 1024
# upstream command class -> (our protocol name, allowed extra keyword arguments)
_COMMANDS = {
    "NECCommand": ("NEC", ("repeat_count", "modulation")),
    "Samsung32Command": ("Samsung32", ("repeat_count", "modulation")),
    "SonyCommand": ("Sony", ("repeat_count", "modulation", "address_bits")),
    "RC5Command": ("RC5", ("repeat_count", "toggle", "modulation")),
    "RC6Command": ("RC6", ("repeat_count", "toggle", "modulation", "mode")),
    "PioneerCommand": ("Pioneer", ("repeat_count", "modulation")),
}


def _int_const(node, consts: Dict[str, int]) -> Optional[int]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    return None


def _module_consts(tree: ast.Module) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            v = _int_const(n.value, out)
            if v is not None:
                out[n.targets[0].id] = v
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            v = _int_const(n.value, out)
            if v is not None:
                out[n.target.id] = v
    return out


def _return_call(fn: ast.FunctionDef) -> Optional[ast.Call]:
    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    if len(body) != 1 or not isinstance(body[0], ast.Return) or not isinstance(body[0].value, ast.Call):
        return None
    return body[0].value


def _is_self_value(node) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "value" and isinstance(node.value, ast.Name)
            and node.value.id == "self")


def parse_source(text: str) -> Tuple[List[Dict], List[str]]:
    """-> ([{"enum", "proto", "bits", "carrier", "codes": {NAME: (proto, bits, data)}}], warnings)."""
    if len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
        return [], ["file too large"]
    try:
        tree = ast.parse(text)
    except SyntaxError as ex:
        return [], [f"syntax error: {ex.msg}"]
    consts = _module_consts(tree)
    out: List[Dict] = []
    warns: List[str] = []
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        members: Dict[str, int] = {}
        fn = None
        for s in cls.body:
            if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
                v = _int_const(s.value, {})
                if v is not None and s.targets[0].id.isupper():
                    members[s.targets[0].id] = v
            elif isinstance(s, ast.FunctionDef) and s.name == "to_command":
                fn = s
        if not members or fn is None:
            continue
        call = _return_call(fn)
        name = call.func.id if call is not None and isinstance(call.func, ast.Name) else ""
        if name not in _COMMANDS:
            warns.append(f"{cls.name}: '{name or 'computed'}' command is not a plain table: skipped")
            continue
        proto, extra = _COMMANDS[name]
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        if call.args or any(k.arg is None for k in call.keywords) or not _is_self_value(kw.get("command")):
            warns.append(f"{cls.name}: command is not self.value: skipped")
            continue
        unknown = set(kw) - {"address", "command"} - set(extra)
        if unknown:
            warns.append(f"{cls.name}: unsupported argument(s) {sorted(unknown)}: skipped")
            continue
        addr = _int_const(kw.get("address"), consts)
        if addr is None:
            warns.append(f"{cls.name}: address is not a constant: skipped")
            continue
        if "mode" in kw and _int_const(kw["mode"], consts) not in (0,):
            warns.append(f"{cls.name}: RC6 mode != 0: skipped")
            continue
        bits = None
        if proto == "Sony":
            ab = _int_const(kw.get("address_bits"), consts)
            if ab not in (5, 8, 13):
                warns.append(f"{cls.name}: Sony address_bits {ab}: skipped")
                continue
            bits = 7 + ab
        codes: Dict[str, Tuple[str, int, int]] = {}
        for mname, val in members.items():
            try:
                codes[mname] = ircodes.encode(proto, addr, val, bits)
            except ircodes.CodeError as ex:
                warns.append(f"{cls.name}.{mname}: {ex}")
        if codes:
            out.append({"enum": cls.name, "proto": proto, "address": addr, "codes": codes,
                        "carrier": ircodes.PROTOCOLS[ircodes.canonical(proto)][2]})
    return out, warns

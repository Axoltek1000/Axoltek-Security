# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""One menu manifest for the device menu tables.

menu_manifest.json (next to this file) is the single source of truth. The copies that must match it:
  the device menu   (checked against this manifest when the device is built)
  device_bridge.py    MENU_LABELS (main menu, the device's MENU_TITLES) and SUBMENU_ITEMS
  gui_server.py       RF_TRANSMIT_SUBMENUS (Python), AXOLTEK_SUBMENUS + AXOLTEK_TRANSMIT_SUBMENUS (JS)
The GUI's LCD mirror (main-menu buttons, first sub-menu, D29_MENU_NAMES) is generated from
device_bridge.MENU_LABELS / SUBMENU_ITEMS when the page is served, so it has no copy of its own.

The parsers below read each copy back so the parity test (and `python -m axoltek.home.menu_manifest`)
can compare them; render_*() print the generated table text for a change. Device v2.9.7 adds the
Infrared rows 5. Home Remotes and 6. Rooms; since v2.9.8 "2. Universal Remote" opens the category
picker (power sweeps, Find my brand, Learn or capture, My remotes).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

MANIFEST_PATH = Path(__file__).with_name("menu_manifest.json")
ROOT = Path(__file__).resolve().parents[3]
GUI_SERVER = ROOT / "tools" / "gui_server.py"


def load() -> Dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def labels(manifest: Dict = None) -> List[List[str]]:
    m = manifest or load()
    return [[it["label"] for it in menu["items"]] for menu in m["menus"]]


def menu_labels(manifest: Dict = None) -> List[str]:
    """The device's main-menu titles ("1. [Wi] Wi-Fi/Network", ...), in menu order."""
    m = manifest or load()
    return [menu["label"] for menu in m["menus"]]


def transmit_table(manifest: Dict = None) -> Dict[int, Tuple[int, ...]]:
    m = manifest or load()
    out = {}
    for menu in m["menus"]:
        idx = tuple(j for j, it in enumerate(menu["items"]) if it.get("transmit"))
        if idx:
            out[int(menu["index"])] = idx
    return out


# ---- parsers of the hand-synced copies ------------------------------------------------------
def gui_js_tables(gui_src: str = None) -> Tuple[List[List[str]], Dict[int, Tuple[int, ...]]]:
    gui_src = gui_src if gui_src is not None else GUI_SERVER.read_text(encoding="utf-8")
    a = gui_src.index("const AXOLTEK_SUBMENUS = [")
    arr = gui_src[gui_src.index("[", a):gui_src.index("];", a) + 1]
    menus = json.loads(arr)
    t = gui_src.index("const AXOLTEK_TRANSMIT_SUBMENUS = {")
    obj = gui_src[t:gui_src.index("};", t)]
    tx = {int(k): tuple(int(x) for x in re.findall(r"\d+", v))
          for k, v in re.findall(r"(\d+):\s*\[([^\]]*)\]", obj)}
    return menus, tx


# ---- renderers --------------------------------------------------------------------------------
def render_python_submenu_items(manifest: Dict = None) -> str:
    return "SUBMENU_ITEMS = " + json.dumps(labels(manifest), indent=4, ensure_ascii=False)


def render_js_submenus(manifest: Dict = None) -> str:
    rows = ",\n".join("  " + json.dumps(r, ensure_ascii=False) for r in labels(manifest))
    return "const AXOLTEK_SUBMENUS = [\n" + rows + "\n];"


def check_all() -> List[str]:
    """Every mismatch between the manifest and the hand-synced copies (empty = in sync)."""
    errs: List[str] = []
    want_labels = labels()
    want_tx = transmit_table()
    sys.path.insert(0, str(ROOT / "tools"))
    from axoltek.rf.device_bridge import MENU_LABELS, SUBMENU_ITEMS  # noqa: E402
    import gui_server  # noqa: E402
    if list(MENU_LABELS) != menu_labels():
        errs.append("device_bridge.MENU_LABELS differs from the menu_manifest.json main-menu labels")
    if [list(r) for r in SUBMENU_ITEMS] != want_labels:
        errs.append("device_bridge.SUBMENU_ITEMS differs from menu_manifest.json")
    lcd = gui_server.render_lcd_mirror_parts()
    if json.loads(lcd["menu_names_json"]) != menu_labels():
        errs.append("gui_server LCD mirror main menu differs from menu_manifest.json")
    if {int(k): tuple(v) for k, v in gui_server.RF_TRANSMIT_SUBMENUS.items()} != want_tx:
        errs.append("gui_server.RF_TRANSMIT_SUBMENUS differs from menu_manifest.json")
    js_menus, js_tx = gui_js_tables()
    if js_menus != want_labels:
        errs.append("gui_server JS AXOLTEK_SUBMENUS differs from menu_manifest.json")
    if js_tx != want_tx:
        errs.append("gui_server JS AXOLTEK_TRANSMIT_SUBMENUS differs from menu_manifest.json")
    return errs


if __name__ == "__main__":
    problems = check_all()
    for p in problems:
        print("MENU DRIFT:", p)
    if not problems:
        print("menu tables in sync with menu_manifest.json")
    sys.exit(1 if problems else 0)

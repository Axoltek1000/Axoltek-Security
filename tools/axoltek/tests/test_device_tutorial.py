# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Structure tests for the Axoltek device guide (docs/axoltek-tutorial, device brief R8).

Every language has the same pages, the same feature sections in the same order and the same six
parts per feature; every image a page references is listed in images/SHOTLIST.json and every
SHOTLIST entry is referenced; the shot steps never start a transmit or protected item; transmit
features are flagged and point to docs/LEGAL.md; the folder ships in the public release and stays
clean for the leak scanner; and the GUI renders every page without passing markup through.
"""
import json
import re
from pathlib import Path

import pytest

import gui_server
from axoltek.rf import device_bridge as db
from axoltek.rf.tutorial_shots import ShotlistError, run_shotlist, validate_shotlist

TOOLS = Path(gui_server.__file__).resolve().parent
REPO = TOOLS.parent
TUT = REPO / "docs" / "axoltek-tutorial"
LANGS = list(gui_server.DEVICE_GUIDE_LANGS)
PAGES = list(gui_server.DEVICE_GUIDE_PAGES)
SECTIONS = ["what", "when", "safe", "steps", "result", "next"]
IMG_RE = re.compile(r"!\[[^\]]*\]\(\.\./images/([^)\s]+)\)")
FEATURE_RE = re.compile(r"<!-- feature: ([a-z0-9-]+) -->")
SECTION_RE = re.compile(r"<!-- section: ([a-z]+) -->")
SHOTLIST = json.loads((TUT / "images" / "SHOTLIST.json").read_text(encoding="utf-8"))
# Features that transmit or act on other equipment: they must carry the transmit flag.
TX_FEATURES = {"wifi-portal", "wifi-travel", "subghz-saved", "subghz-universal", "nfc-saved",
               "ir-universal", "ir-saved", "ir-projector",
               "ir-home-remotes", "ir-rooms",   # v2.9.7 A2: daily-use remote pages (one wheel press per send)
               "ir-heat-pump"}                  # v2.9.9 R2 (U1): heat pump / AC remote (press-to-send)


def _read(lang, page):
    return (TUT / lang / f"{page}.md").read_text(encoding="utf-8")


def _features(text):
    """[(feature_id, [section ids in order], {section: body})]"""
    out = []
    parts = FEATURE_RE.split(text)
    for i in range(1, len(parts), 2):
        fid, body = parts[i], parts[i + 1]
        secs = SECTION_RE.split(body)
        order = [secs[j] for j in range(1, len(secs), 2)]
        bodies = {secs[j]: secs[j + 1] for j in range(1, len(secs), 2)}
        out.append((fid, order, bodies))
    return out


def test_languages_match_the_gui_and_i18n():
    from axoltek.i18n import LANGUAGES
    assert set(LANGS) == set(LANGUAGES)
    assert len(LANGS) == 10


@pytest.mark.parametrize("lang", LANGS)
def test_every_language_has_exactly_the_same_pages(lang):
    files = sorted(p.name for p in (TUT / lang).glob("*"))
    assert files == sorted(f"{p}.md" for p in PAGES)


@pytest.mark.parametrize("page", [p for p in PAGES if p != "index"])
def test_same_features_and_sections_in_every_language(page):
    ref = _features(_read("en", page))
    assert ref, page
    for lang in LANGS:
        got = _features(_read(lang, page))
        assert [f for f, _, _ in got] == [f for f, _, _ in ref], (lang, page)
        for fid, order, bodies in got:
            assert order == SECTIONS, (lang, fid, order)
            for sec in SECTIONS:
                # Every part has real content after its heading.
                lines = [ln for ln in bodies[sec].splitlines() if ln.strip() and not ln.startswith("#")]
                assert lines, (lang, fid, sec)
            assert re.search(r"^1\. ", bodies["steps"], re.M), (lang, fid)  # numbered button presses


@pytest.mark.parametrize("page", [p for p in PAGES if p != "index"])
def test_step_counts_and_images_identical_across_languages(page):
    ref = {f: (len(re.findall(r"^\d+\. ", b["steps"], re.M)), IMG_RE.findall(b["steps"]))
           for f, _, b in _features(_read("en", page))}
    for lang in LANGS:
        got = {f: (len(re.findall(r"^\d+\. ", b["steps"], re.M)), IMG_RE.findall(b["steps"]))
               for f, _, b in _features(_read(lang, page))}
        assert got == ref, (lang, page)


def test_every_menu_module_has_a_page_and_every_menu_item_is_covered():
    module_pages = ["wifi-network", "sub-ghz", "nfc", "ble-24ghz", "infrared", "badusb-usb", "voice-audio",
                    "field-walk", "settings-selftest"]
    assert set(module_pages) | {"index", "getting-started", "war-room"} == set(PAGES)
    en_all = "\n".join(_read("en", p) for p in module_pages)
    for menu, items in enumerate(db.SUBMENU_ITEMS):
        for item in items[:-1]:  # every item except [Back to Main] is explained somewhere
            assert re.sub(r"^\d+\. ", "", item) in en_all, (menu, item)


def test_images_referenced_equal_shotlist_entries():
    referenced = set()
    for lang in LANGS:
        for page in PAGES:
            refs = IMG_RE.findall(_read(lang, page))
            for r in refs:
                assert re.fullmatch(r"[a-z0-9]+-[a-z0-9-]+-[a-z]+\.png", r), r
            if lang == "en":
                referenced |= set(refs)
            else:
                assert set(refs) == set(IMG_RE.findall(_read("en", page))), (lang, page)
    listed = {s["file"] for s in SHOTLIST["shots"] if not s.get("pending_capture")}
    assert referenced == listed
    assert len({s["file"] for s in SHOTLIST["shots"]}) == len(SHOTLIST["shots"])  # no duplicates


def test_every_referenced_image_exists_and_pending_shots_are_not_referenced():
    # v2.9.7 review: a page must never point at a PNG that is not in the images folder (the GUI
    # device guide would show a broken image). A shot listed for a newer firmware carries
    # "pending_capture": true until it is captured; once its PNG exists, drop the flag and add the
    # image to the pages in every language.
    for lang in LANGS:
        for page in PAGES:
            for r in IMG_RE.findall(_read(lang, page)):
                assert (TUT / "images" / r).is_file(), (lang, page, r)
    for s in SHOTLIST["shots"]:
        if s.get("pending_capture"):
            assert not (TUT / "images" / s["file"]).exists(), (s["file"], "captured: clear pending_capture")
        else:
            assert (TUT / "images" / s["file"]).is_file(), s["file"]


def test_no_placeholder_images_only_real_pngs():
    for p in (TUT / "images").iterdir():
        if p.name == "SHOTLIST.json":
            continue
        assert p.suffix == ".png" and p.name in {s["file"] for s in SHOTLIST["shots"]}, p.name
        assert p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" and p.stat().st_size > 200, p.name


def test_shotlist_steps_are_safe():
    shots = validate_shotlist(SHOTLIST)
    tx = gui_server.RF_TRANSMIT_SUBMENUS
    for s in shots:
        assert s["caption"].strip() and s["page"] in PAGES
        for st in s["steps"]:
            if st.get("rpc") == "ui_goto" and st.get("run"):
                m, sub = st["menu"], st["sub"]
                assert sub not in tx.get(m, ()), s["file"]                      # never a transmit item
                assert sub not in gui_server.RUN_START_PROTECTED.get(m, ()), s["file"]
                assert (m, sub) != (8, 3), s["file"]                             # the pairing PIN screen
            if st.get("rpc") == "ui_goto":
                assert 0 <= st["menu"] < len(db.SUBMENU_ITEMS)
                assert -1 <= st["sub"] < len(db.SUBMENU_ITEMS[st["menu"]])


def test_shotlist_runner_refuses_unsafe_steps_and_captures_with_a_fake_bridge(tmp_path):
    bad = {"shots": [{"file": "x-y-z.png", "caption": "c", "steps": [{"rpc": "ui_input", "input": "select"},
                                                                      {"capture": True}]}]}
    with pytest.raises(ShotlistError):
        validate_shotlist(bad)
    with pytest.raises(ShotlistError):
        validate_shotlist({"shots": [{"file": "a-b-c.png", "steps": [{"rpc": "subghz_tx"}, {"capture": True}]}]})

    class FakeBridge:
        def __init__(self):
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
            # a real (multi-colour) frame: uniform frames are refused, see test_device_shadow_fb.py
            return {"png": db.rgb565be_to_png(b"\x00\x00\xff\xff\x00\x00\xf8\x00", 2, 2), "uniform": False, "privacy_mode": True}

    fb = FakeBridge()
    one = {"shots": [s for s in SHOTLIST["shots"] if s["kind"] == "run"][:1]}
    res = run_shotlist(fb, one, tmp_path, sleep=lambda s: None)
    assert res["failed"] == [] and len(res["written"]) == 1
    assert (tmp_path / res["written"][0]).read_bytes()[:4] == b"\x89PNG"
    assert ("send", {"cmd": "ui_input", "input": "back"}, True) in fb.calls  # restores the device


def test_transmit_features_are_flagged_and_point_to_legal():
    for lang in LANGS:
        for page in PAGES:
            if page == "index":
                continue
            for fid, _, bodies in _features(_read(lang, page)):
                safe = bodies["safe"]
                assert "](../../LEGAL.md)" in safe, (lang, fid)
                flagged = safe.lstrip("\n").startswith("### ") and "\n> **" in safe
                assert flagged == (fid in TX_FEATURES), (lang, fid)


def test_spdx_header_and_relative_links_resolve():
    for lang in LANGS:
        for page in PAGES:
            text = _read(lang, page)
            # REUSE-IgnoreStart
            assert text.startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->"), (lang, page)
            # REUSE-IgnoreEnd
            for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)\s]+)\)", text):
                if target.startswith(("https://", "#")):
                    continue
                assert (TUT / lang / target).resolve().is_file(), (lang, page, target)


def test_menu_labels_match_the_firmware_tables():
    for page in PAGES:
        for m_label, s_label in re.findall(r"`(\d\. \[[A-Za-z]{2}\][^`]*)` > `([^`]+)`", _read("en", page)):
            m = db.MENU_LABELS.index(m_label)
            assert s_label in db.SUBMENU_ITEMS[m], (page, s_label)


def test_tutorial_ships_in_the_public_release_and_is_leak_clean():
    exporter = (TOOLS / "Export-PublicRelease.ps1").read_text(encoding="utf-8")
    allow = re.search(r'\$allowlistDirs = @\(([^)]*)\)', exporter).group(1)
    assert '"docs"' in allow
    excludes = exporter[exporter.index("$excludeRelPaths"):exporter.index("$privateKeyPatterns")]
    assert "axoltek-tutorial" not in excludes and '"docs"' not in excludes
    reuse = (REPO / "REUSE.toml").read_text(encoding="utf-8")
    assert '"docs/**"' in reuse and "Apache-2.0" in reuse
    mac = re.compile(r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
    for p in TUT.rglob("*"):
        if p.is_file() and p.suffix in (".md", ".json"):
            t = p.read_text(encoding="utf-8")
            assert not mac.search(t), p
            assert not re.search(r"[cC]:[\\/][uU]sers[\\/]", t), p
            assert not re.search(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b", t), p
            assert "axoltek2026" not in t, p                                  # the pairing-AP passphrase


@pytest.mark.parametrize("lang", LANGS)
def test_gui_renders_every_page_safely(lang):
    for page in PAGES:
        html_out = gui_server.render_device_guide(_read(lang, page), lang)
        assert "<script" not in html_out.lower() and "<!-- section" not in html_out
        for src in re.findall(r'<img src="([^"]+)"', html_out):
            assert re.fullmatch(r"/device-guide/images/[a-z0-9-]+\.png", src)
        for href in re.findall(r'<a href="([^"]+)"', html_out):
            assert href.startswith(("/device-guide/", "/legal/", "https://", "#")), href


WARROOM_FEATURES = ["warroom-what", "warroom-phone", "warroom-card", "warroom-decide", "warroom-undo"]


@pytest.mark.parametrize("lang", LANGS)
def test_war_room_chapter_for_approvers_in_every_language(lang):
    """The war-room chapter (for the two non-technical approvers) exists in every language, is
    listed in that language's index, covers what Go / No-Go / waiting and undo mean, uses the
    exact GUI labels of that language and never claims the clock line acts on its own."""
    from axoltek import i18n
    text = _read(lang, "war-room")
    assert [f for f, _, _ in _features(text)] == WARROOM_FEATURES
    assert "(war-room.md)" in _read(lang, "index")
    assert not IMG_RE.findall(text)                       # pictures live in the GUI user guide
    assert f"](../../user/{lang}/user-guide.md)" in text
    cat = i18n.load_catalog(lang)
    for key in ("wr.ui.go", "wr.ui.no_go", "wr.ui.run_plan", "wr.ui.prepare_undo", "wr.ui.close",
                "wr.ui.open", "wr.card.label.analogy", "wr.card.label.undo", "dfc.title"):
        assert f"**{cat[key].strip()}**" in text, (lang, key)
    assert "24" in _features(text)[1][2]["safe"]           # the 24 h wait for a new approver phone


def test_renderer_escapes_markup_and_drops_unknown_links():
    out = gui_server.render_device_guide(
        "# T<script>\n\nHi <img src=x onerror=alert(1)> [x](javascript:alert(1)) [y](../../../etc/passwd.md) "
        "![a](../images/../../secret.png) **b** `c`\n", "en")
    assert "<script>" not in out and "<img src=x" not in out
    assert 'href="javascript' not in out and "/etc/" not in out and "secret.png" not in out
    assert "<b>b</b>" in out and "<code>c</code>" in out

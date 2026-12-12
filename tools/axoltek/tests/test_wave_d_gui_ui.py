# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Milestone 3 (Waves D + E), lane GUI: the war-room page and assets (contract 3.8 and 5.5).

* warroom.js / phone.html: no inline handlers, no inline styles, no innerHTML-like sinks, no eval, no external URL;
  the only global is window.AxoltekWarroom.
* render_phone_page: one complete document; every value escaped; the i18n block cannot be broken out of; the nonce,
  base path and csrf are validated; no inline script code.
* render_refusal_page: static text only.
* asset(): only the two names; fixed content types; hashes match the bytes.
* warroom.css: system fonts, no external resource, 48 px targets, reduced motion, dark mode, the four layout classes.
* Every message key warroom.js uses exists in English and reaches the phone (prefix subset).
"""
import hashlib
import html.parser
import json
import pathlib
import re

import pytest

from axoltek import warroom_ui as wu
from axoltek.i18n import CATALOG

HERE = pathlib.Path(wu.__file__).resolve().parent
JS = (HERE / "warroom.js").read_text(encoding="utf-8")
CSS = (HERE / "warroom.css").read_text(encoding="utf-8")
PHONE = (HERE / "phone.html").read_text(encoding="utf-8")
NONCE = "AbCdEfGhIjKlMnOpQrStUv"
SPDX = "SPDX-License-Identifier: Apache-2.0"


def _strip_js_comments(src):
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    lines = [line for line in src.splitlines() if not line.strip().startswith("//")]
    return "\n".join(re.sub(r"\s//\s.*$", "", line) for line in lines)


class Collector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.scripts = []
        self._in_script = None

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == "script":
            self._in_script = {"attrs": dict(attrs), "text": ""}

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script is not None:
            self.scripts.append(self._in_script)
            self._in_script = None

    def handle_data(self, data):
        if self._in_script is not None:
            self._in_script["text"] += data


def _parse(doc):
    c = Collector()
    c.feed(doc)
    c.close()
    return c


def _page(**kw):
    args = {"lang": "en", "nonce": NONCE, "i18n": {"wr.ui.title": "War room", "wr.phone.title": "Axoltek war room"},
            "base_path": "/v1/warroom/tok-123", "csrf": "ab" * 32}
    args.update(kw)
    return wu.render_phone_page(**args)


# ---- files ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["__init__.py", "warroom.js", "warroom.css", "phone.html"])
def test_spdx_headers(name):
    head = (HERE / name).read_text(encoding="utf-8").splitlines()[:3]
    assert any(SPDX in line for line in head), name
    assert any("SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors" in line for line in head)


@pytest.mark.parametrize("pattern", [
    r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\s*\(", r"new\s+Function",
    r"setTimeout\s*\(\s*['\"]", r"setInterval\s*\(\s*['\"]", r"javascript:", r"\.style\.", r"cssText",
    r"setAttribute\(\s*['\"]style", r"setAttribute\(\s*['\"]on",
    r"createRange\(\)\.createContextualFragment", r"DOMParser", r"srcdoc", r"localStorage", r"sessionStorage",
    r"document\.cookie",
])
def test_js_has_no_dangerous_sinks(pattern):
    code = _strip_js_comments(JS)
    assert not re.search(pattern, code), pattern


def test_js_only_event_source_onerror_property():
    """The one on* property is EventSource.onerror (a function, not markup)."""
    code = _strip_js_comments(JS)
    props = re.findall(r"\.(on[a-z]+)\s*=", code)
    assert props == ["onerror"]


def test_js_no_external_urls_and_one_global():
    code = _strip_js_comments(JS)
    urls = re.findall(r"https?://[^\s'\"]+", code)
    assert urls == ["http://www.w3.org/2000/svg"]
    assignments = set(re.findall(r"window\.([A-Za-z_$][\w$]*)\s*=", code))
    defined = set(re.findall(r"defineProperty\(window,\s*'([^']+)'", code))
    assert assignments <= {"AxoltekWarroom"} and defined == {"AxoltekWarroom"}
    assert code.lstrip().startswith("(function () {") and "'use strict'" in code


def test_js_icons_built_with_create_element_ns():
    assert "createElementNS(SVG_NS, 'svg')" in JS and "createElementNS(SVG_NS, 'path')" in JS


def test_js_desktop_uses_fetch_with_token_and_phone_uses_eventsource():
    assert "'X-Axoltek-Token'" in JS and "headers['Last-Event-ID'] = last" in JS
    assert "new EventSource(this.url('stream'))" in JS
    assert "credentials: 'same-origin'" in JS and "redirect: 'error'" in JS


def test_js_message_keys_exist_and_reach_phone():
    keys = set(re.findall(r"t\(\s*'((?:wr|help)\.[A-Za-z0-9_.]+)'", JS))
    keys |= set(re.findall(r"t\.has\(\s*'((?:wr)\.[A-Za-z0-9_.]+)'", JS))
    assert len(keys) > 60
    missing = sorted(k for k in keys if k not in CATALOG)
    assert not missing, missing
    not_on_phone = sorted(k for k in keys if not k.startswith(wu.PHONE_KEY_PREFIXES))
    assert not not_on_phone, not_on_phone


def test_js_dynamic_key_families_exist():
    for state in ("waiting", "waiting_second", "approved", "running", "done", "refused", "expired", "advice",
                  "watching"):
        assert "wr.state." + state in CATALOG
    for stage in ("handshake_opened", "joined", "minted", "expired", "revoked"):
        assert "wr.ui.seal." + stage in CATALOG
    for stage in ("reminded", "backups_paged", "expired"):
        assert "wr.ui.esc." + stage in CATALOG
    for c in ("low", "medium", "high"):
        assert "wr.ui.confidence." + c in CATALOG
    for r in ("device_revoked", "link_revoked", "incident_closed", "expired", "thread_damaged"):
        assert "wr.api." + r in CATALOG
    assert "wr.ui.bye.stop" in CATALOG


def test_phone_html_template_rules():
    p = _parse(PHONE[PHONE.index("<!DOCTYPE html>"):])
    for tag, attrs in p.tags:
        assert "style" not in attrs, tag
        assert not any(a.startswith("on") for a in attrs), (tag, attrs)
    scripts = p.scripts
    assert len(scripts) == 2
    assert scripts[0]["attrs"] == {"type": "application/json", "id": "wr-i18n", "nonce": "{{NONCE}}"}
    assert scripts[1]["attrs"]["nonce"] == "{{NONCE}}" and scripts[1]["text"].strip() == ""
    assert scripts[1]["attrs"]["src"].startswith("/v1/warroom-assets/warroom.js?v=")
    assert "<style" not in PHONE and "javascript:" not in PHONE and "http" not in PHONE.split("-->", 2)[-1]


# ---- render_phone_page ---------------------------------------------------------------------------------------------
def test_phone_page_complete_document():
    doc = _page(lang="de")
    assert doc.startswith("<!DOCTYPE html>") and "{{" not in doc
    p = _parse(doc)
    html_attrs = dict(p.tags[0][1])
    assert p.tags[0][0] == "html" and html_attrs == {"lang": "de", "dir": "ltr"}
    metas = [a for t, a in p.tags if t == "meta"]
    assert {"name": "viewport", "content": "width=device-width, initial-scale=1, viewport-fit=cover"} in metas
    link = [a for t, a in p.tags if t == "link"][0]
    assert link == {"rel": "stylesheet", "href": "/v1/warroom-assets/warroom.css?v=" + wu.asset_version("warroom.css")}
    js = p.scripts[1]["attrs"]
    assert js == {"nonce": NONCE, "src": "/v1/warroom-assets/warroom.js?v=" + wu.asset_version("warroom.js")}
    root = [a for t, a in p.tags if t == "main"][0]
    assert root["data-base-path"] == "/v1/warroom/tok-123" and root["data-csrf"] == "ab" * 32
    assert root["data-surface"] == "phone"


HOSTILE = {
    "wr.ui.title": "</script><script>window.__wr_pwned=1</script>",
    "wr.ui.note_send": "<!-- <script> -->",
    "wr.ui.go": "Go  ‮",
    "wr.ui.no_go": "a & b > c \" ' /",
    "wr.phone.title": "<b onmouseover=x>T</b>",
    "bad key<>": "dropped",
    "wr.ui.number": 5,
}


def test_phone_page_i18n_block_is_inert():
    doc = _page(i18n=HOSTILE)
    p = _parse(doc)
    data_block = p.scripts[0]
    assert data_block["attrs"]["type"] == "application/json"
    raw = data_block["text"]
    for bad in ("<", ">", "&", "/", " ", " "):
        assert bad not in raw, bad
    assert all(ord(ch) < 128 for ch in raw)
    parsed = json.loads(raw)
    assert parsed["wr.ui.title"] == HOSTILE["wr.ui.title"] and parsed["wr.ui.go"] == HOSTILE["wr.ui.go"]
    assert "bad key<>" not in parsed and "wr.ui.number" not in parsed
    # exactly two script elements: no injected one
    assert len(p.scripts) == 2 and doc.count("<script") == 2
    # the title is escaped text
    assert "<b onmouseover" not in doc and "&lt;b onmouseover=x&gt;T&lt;/b&gt;" in doc


@pytest.mark.parametrize("nonce", ["", "short", "a b c d e f g h i j", "<script>aaaaaaaaaaaa", None, "x" * 200])
def test_phone_page_bad_nonce(nonce):
    with pytest.raises(ValueError):
        _page(nonce=nonce)


@pytest.mark.parametrize("bp", ["//evil.example.com/x", "http://evil.example.com", "/v1/../admin", "v1/warroom",
                                "/v1/warroom\\x", "/v1/warroom?x=1", "/v1/warroom#x", "javascript:alert(1)", "",
                                "/v1/\"onload=x", None])
def test_phone_page_bad_base_path(bp):
    with pytest.raises(ValueError):
        _page(base_path=bp)


@pytest.mark.parametrize("csrf", ['"><script>', "a b", "x" * 300, None])
def test_phone_page_bad_csrf(csrf):
    with pytest.raises(ValueError):
        _page(csrf=csrf)


def test_phone_page_lang_and_dir_sanitised():
    p = _parse(_page(lang='en" onload="x', dir_attr="sideways"))
    assert dict(p.tags[0][1]) == {"lang": "en", "dir": "ltr"}
    p = _parse(_page(lang="zh-Hant", dir_attr="rtl"))
    assert dict(p.tags[0][1]) == {"lang": "zh-Hant", "dir": "rtl"}


def test_phone_page_no_inline_code_or_handlers():
    doc = _page(i18n=HOSTILE)
    p = _parse(doc)
    for tag, attrs in p.tags:
        assert "style" not in attrs
        assert not any(k.startswith("on") for k in attrs)
    code_scripts = [s for s in p.scripts if s["attrs"].get("type") != "application/json"]
    assert all(s["text"].strip() == "" and "src" in s["attrs"] for s in code_scripts)


def test_placeholder_values_are_not_reinterpreted():
    doc = _page(i18n={"wr.phone.title": "{{NONCE}} {{CSRF}}"})
    p = _parse(doc)
    title = doc[doc.index("<title>") + 7: doc.index("</title>")]
    assert title == "{{NONCE}} {{CSRF}}"
    assert p.scripts[1]["attrs"]["nonce"] == NONCE


# ---- refusal page --------------------------------------------------------------------------------------------------
def test_refusal_page_static():
    doc = wu.render_refusal_page(lang="fr", reason_key="wr.api.expired",
                                 i18n={"wr.api.expired": "Lien <expiré> & fini", "wr.phone.title": "Salle"})
    assert "<script" not in doc and "<form" not in doc and "<a " not in doc
    assert "Lien &lt;expiré&gt; &amp; fini" in doc
    p = _parse(doc)
    assert dict(p.tags[0][1])["lang"] == "fr"
    for tag, attrs in p.tags:
        assert "style" not in attrs and not any(k.startswith("on") for k in attrs)


def test_refusal_page_unknown_reason_falls_back():
    doc = wu.render_refusal_page(lang="en", reason_key="../../etc/passwd",
                                 i18n={"wr.api.not_found": "Not found.", "../../etc/passwd": "leak"})
    assert "Not found." in doc and "leak" not in doc
    doc = wu.render_refusal_page(lang="en", reason_key="wr.api.gui_session", i18n={})
    assert "Not found." in doc


# ---- assets --------------------------------------------------------------------------------------------------------
def test_asset_names_and_types():
    assert wu.ASSET_NAMES == ("warroom.css", "warroom.js")
    data, ctype = wu.asset("warroom.js")
    assert ctype == "text/javascript; charset=utf-8" and data == (HERE / "warroom.js").read_bytes()
    assert wu.asset("warroom.css")[1] == "text/css; charset=utf-8"
    for name in wu.ASSET_NAMES:
        assert wu.asset_sha256(name) == hashlib.sha256(wu.asset(name)[0]).hexdigest()
        assert re.fullmatch(r"[0-9a-f]{8}", wu.asset_version(name))


@pytest.mark.parametrize("name", ["phone.html", "__init__.py", "../warroom.js", "WARROOM.JS", "warroom.js ", "",
                                  None, "warroom.css/../__init__.py", 5])
def test_asset_refuses_everything_else(name):
    with pytest.raises(KeyError):
        wu.asset(name)
    with pytest.raises(KeyError):
        wu.asset_sha256(name)


def test_phone_subset():
    cat = {"wr.ui.go": "Go", "wr.api.csrf": "x", "wr.det.token_replay.title": "T", "adf.secret": "no",
           "help.wr_room.title": "no", "wr.detect.title": "no", "wr.health.title": "no", "wr.unavailable": "u"}
    sub = wu.phone_i18n_keys(cat)
    assert set(sub) == {"wr.ui.go", "wr.api.csrf", "wr.det.token_replay.title", "wr.unavailable"}
    full = wu.phone_i18n_keys(CATALOG)
    assert all(k.startswith("wr.") for k in full)
    assert all(k in full for k in CATALOG if k.startswith(("wr.ui.", "wr.api.", "wr.card.", "wr.state.")))


# ---- css -----------------------------------------------------------------------------------------------------------
def test_css_rules():
    assert "url(" not in CSS and "@import" not in CSS and "@font-face" not in CSS
    assert "system-ui" in CSS
    assert "prefers-color-scheme: dark" in CSS and "prefers-reduced-motion: reduce" in CSS
    motion = CSS[CSS.index("prefers-reduced-motion: reduce"):]
    motion = motion[:motion.index("}\n}") + 3]
    for dur in re.findall(r"duration:\s*([0-9.]+)s", motion):
        assert float(dur) <= 0.01
    for sel in (".wr-btn {", ".wr-tab {", ".wr-input {", ".wr-tech-summary {"):
        block = CSS[CSS.index(sel):]
        block = block[:block.index("}")]
        assert "min-height: 48px" in block, sel
    assert "gap: 12px" in CSS[CSS.index(".wr-btn-row {"):][:80]
    for q in ("@container wr (max-width: 599.98px)", "@container wr (max-width: 400px)",
              "@container wr (min-width: 600px) and (max-width: 1199.98px)", "@container wr (min-width: 1200px)"):
        assert q in CSS, q
    assert "grid-template-columns: minmax(0, 58fr) minmax(0, 42fr)" in CSS
    assert "overflow-wrap: anywhere" in CSS
    assert ":focus-visible" in CSS and "outline: 3px solid" in CSS


def _lum(hexcol):
    rgb = [int(hexcol[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _palettes():
    light = dict(re.findall(r"(--wr-[a-z-]+):\s*(#[0-9a-f]{6})", CSS[:CSS.index("@media (prefers-color-scheme: dark)")]))
    dark_block = CSS[CSS.index("@media (prefers-color-scheme: dark)"):]
    dark_block = dark_block[:dark_block.index("}\n}")]
    dark = dict(re.findall(r"(--wr-[a-z-]+):\s*(#[0-9a-f]{6})", dark_block))
    return light, dark


@pytest.mark.parametrize("fg,bg", [
    ("--wr-text", "--wr-bg"), ("--wr-text", "--wr-surface"), ("--wr-text", "--wr-card"), ("--wr-muted", "--wr-bg"),
    ("--wr-muted", "--wr-surface"), ("--wr-muted", "--wr-card"), ("--wr-go-text", "--wr-go-bg"),
    ("--wr-nogo-text", "--wr-nogo-bg"), ("--wr-sec-text", "--wr-sec-bg"), ("--wr-warn-text", "--wr-warn-bg"),
    ("--wr-err-text", "--wr-err-bg"), ("--wr-ai-text", "--wr-ai-bg"), ("--wr-accent", "--wr-card"),
    ("--wr-accent", "--wr-surface"), ("--wr-ok-text", "--wr-card"), ("--wr-ok-text", "--wr-sec-bg"),
    ("--wr-text", "--wr-sec-bg"), ("--wr-muted", "--wr-sec-bg"),
])
def test_css_contrast_light_and_dark(fg, bg):
    for pal in _palettes():
        assert _ratio(pal[fg], pal[bg]) >= 4.5, (fg, bg, pal[fg], pal[bg])


def test_css_focus_and_border_contrast():
    for pal in _palettes():
        for bg in ("--wr-bg", "--wr-surface", "--wr-card"):
            assert _ratio(pal["--wr-focus"], pal[bg]) >= 3.0
            assert _ratio(pal["--wr-border"], pal[bg]) >= 3.0


# ---- GUI page block --------------------------------------------------------------------------------------------------
def test_gui_block_has_no_inner_html():
    import gui_server as g
    src = open(g.__file__, encoding="utf-8").read()
    a = src.index("// ---- Milestone 3 (Waves D + E): war room drawer")
    b = src.index("// ---- Wave 5: the owner's fix catalogue key", a)
    block = src[a:b]
    for bad in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "eval("):
        assert bad not in block, bad
    assert "\\" not in block       # the page is a Python string: no escape sequences to get wrong
    keys = set(re.findall(r'"((?:wr|adf)\.[a-z0-9_.]+)"', block))
    missing = sorted(k for k in keys if k not in CATALOG and not k.endswith("."))
    assert not missing, missing

def test_decide_gating_per_surface():
    """The phone decides only when CORE says so (state.can_decide, which is true only for a participant's enrolled
    phone); the desktop shows Go / No-Go only with the GUI's decide handler (the M2 routes check people, devices and
    the seal) and only for an open incident whose record is intact."""
    m = re.search(r"var canDecide = this\.surface === 'desktop' \?\s*\((.*?)\) :\s*\((.*?)\);", JS, re.S)
    assert m, "decide gating not found in warroom.js"
    desktop, phone = m.group(1), m.group(2)
    assert "typeof this.opts.onDecide === 'function'" in desktop
    assert "inc.state !== 'closed'" in desktop and "st.chain !== 'changed'" in desktop
    assert "can_decide !== false" in phone and "onDecide" not in phone

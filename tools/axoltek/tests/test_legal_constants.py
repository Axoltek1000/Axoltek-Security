# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LIC-12: the legal constants in axoltek/legal.py are the single source of truth.

Guarantees promised by the comments in tools/axoltek/legal.py and tools/gui_server.py:
  - LICENSE_ID is "Apache-2.0" and the attribution line is built from the constants;
  - LEGAL_ATTRIBUTION equals the attribution line quoted in NOTICE (NOTICE wraps it
    over two lines, so the only normalisation is joining that line wrap into a single space);
  - every copy of the project source URL anywhere in tools/ equals SOURCE_CODE_URL;
  - the literal copies in the GUI dashboard HTML (footer and About / Legal panel) match the constants;
  - the report footers (_legal_footer.*.j2) take the strings from the Jinja global ``legal`` and carry
    the verbatim third-party data attributions listed in THIRD-PARTY-NOTICES.md section 8.

Source files are read as text (gui_server is not imported) so this test stays fast and side-effect free.
"""
import html
import re
from pathlib import Path

import pytest

from axoltek import legal
from axoltek.legal import (
    LEGAL_ATTRIBUTION,
    LEGAL_COPYRIGHT,
    LICENSE_ID,
    SOURCE_CODE_URL,
    TEMPLATE_GLOBALS,
)

TOOLS = Path(legal.__file__).resolve().parents[1]
REPO = TOOLS.parent
TEMPLATES = TOOLS / "axoltek" / "report" / "templates"
GUI_SRC = (TOOLS / "gui_server.py").read_text(encoding="utf-8")

# Text file types under tools/ that could carry a copy of the source URL.
_TEXT_SUFFIXES = {".py", ".j2", ".js", ".html", ".htm", ".css", ".ps1", ".psm1", ".psd1", ".sh",
                  ".json", ".md", ".txt", ".toml", ".yaml", ".yml", ".xml", ".service", ".timer"}
# Any GitHub URL under the project's organisation (scheme optional, so bare "github.com/axoltek/x" counts).
_PROJECT_URL_RE = re.compile(r"(?:https?://)?github\.com/axoltek/[A-Za-z0-9._-]+", re.IGNORECASE)


def _ws(text: str) -> str:
    """Collapse runs of whitespace (line wraps, indentation) to a single space."""
    return re.sub(r"\s+", " ", text).strip()


# ----------------------------------------------------------------------------------------------
# The constants themselves
# ----------------------------------------------------------------------------------------------

def test_license_id_is_apache_2_0():
    assert LICENSE_ID == "Apache-2.0"
    assert legal.LICENSE_NAME == "Apache License 2.0"
    assert legal.WEBSITE_URL == "https://www.axoltek.net"


def test_attribution_is_built_from_the_constants():
    assert LEGAL_ATTRIBUTION == f"Based on Axoltek (axoltek.net) - {LICENSE_ID} - {SOURCE_CODE_URL}"
    assert SOURCE_CODE_URL.startswith("https://") and not SOURCE_CODE_URL.endswith("/")


def test_constants_are_plain_ascii():
    # Verbatim legal strings: no smart quotes, dashes or non-breaking spaces that would break a
    # byte-for-byte comparison with NOTICE or render differently across report formats.
    for value in (LICENSE_ID, SOURCE_CODE_URL, LEGAL_COPYRIGHT, LEGAL_ATTRIBUTION):
        assert value.isascii(), value


def test_template_globals_mirror_the_constants():
    assert TEMPLATE_GLOBALS == {
        "license_id": LICENSE_ID,
        "license_name": legal.LICENSE_NAME,
        "source_url": SOURCE_CODE_URL,
        "website_url": legal.WEBSITE_URL,
        "copyright": LEGAL_COPYRIGHT,
        "attribution": LEGAL_ATTRIBUTION,
        "default_data_sources": legal.data_sources_used(),
        "data_attribution_texts": {k: v["text"] for k, v in legal.DATA_ATTRIBUTIONS.items()
                                   if v["kind"] == "data"},
    }


# ----------------------------------------------------------------------------------------------
# NOTICE (Apache-2.0 NOTICE file: copyright and the attribution line)
# ----------------------------------------------------------------------------------------------

def test_attribution_matches_notice_verbatim():
    notice = (REPO / "NOTICE").read_text(encoding="utf-8")
    m = re.search(r'The attribution line reads:\s*"([^"]+)"', notice)
    assert m, "NOTICE no longer quotes the attribution line after 'The attribution line reads:'"
    quoted = m.group(1)
    # If NOTICE ever wraps the quoted line, the wrap (newline plus indentation) is the only thing joined.
    # Every other character must match LEGAL_ATTRIBUTION exactly.
    assert re.sub(r"\n[ \t]*", " ", quoted) == LEGAL_ATTRIBUTION
    assert "Required Notice" not in notice and "PolyForm" not in notice


def test_copyright_matches_notice():
    notice = (REPO / "NOTICE").read_text(encoding="utf-8")
    assert LEGAL_COPYRIGHT + "." in notice


# ----------------------------------------------------------------------------------------------
# Source URL consistency across tools/
# ----------------------------------------------------------------------------------------------

def _tools_text_files():
    tests_dir = TOOLS / "axoltek" / "tests"
    for path in TOOLS.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        if "__pycache__" in path.parts or "node_modules" in path.parts:
            continue
        if tests_dir in path.parents:
            continue  # tests quote the URL on purpose
        yield path


def test_every_source_url_copy_in_tools_matches_source_code_url():
    canonical = SOURCE_CODE_URL.lower()
    bad = []
    for path in _tools_text_files():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _PROJECT_URL_RE.finditer(text):
            url = m.group(0)
            if not url.lower().startswith("http"):
                url = "https://" + url
            if url.lower() != canonical:
                line = text.count("\n", 0, m.start()) + 1
                bad.append(f"{path.relative_to(REPO)}:{line}: {m.group(0)}")
    assert not bad, "source URL diverges from axoltek.legal.SOURCE_CODE_URL:\n" + "\n".join(bad)


# ----------------------------------------------------------------------------------------------
# GUI (tools/gui_server.py)
# ----------------------------------------------------------------------------------------------

def test_gui_imports_the_constants_from_axoltek_legal():
    assert re.search(r"^from axoltek\.legal import [^\n]*\bLEGAL_ATTRIBUTION\b", GUI_SRC, re.M)
    assert re.search(r"^from axoltek\.legal import [^\n]*\bSOURCE_CODE_URL\b", GUI_SRC, re.M)
    assert re.search(r"^from axoltek\.legal import [^\n]*\bLEGAL_COPYRIGHT\b", GUI_SRC, re.M)


def test_gui_legal_info_endpoint_serves_the_constants():
    start = GUI_SRC.index('url.path == "/api/legal/info"')
    block = GUI_SRC[start:start + 800]
    assert '"attribution": LEGAL_ATTRIBUTION' in block
    assert '"copyright": LEGAL_COPYRIGHT' in block
    assert '"sourceUrl": SOURCE_CODE_URL' in block
    lic = re.search(r'"licence":\s*"([^"]+)"', block)
    if lic:
        assert lic.group(1) == LICENSE_ID
    else:
        assert '"licence": LICENSE_ID' in block


@pytest.mark.parametrize("element_id", ["legal-footer-attrib", "legal-attribution"])
def test_gui_html_attribution_literals_match(element_id):
    m = re.search(r'id="%s"[^>]*>([^<]*)<' % re.escape(element_id), GUI_SRC)
    assert m, f"#{element_id} not found in the dashboard HTML"
    assert html.unescape(m.group(1)) == LEGAL_ATTRIBUTION


def test_gui_html_source_link_matches():
    m = re.search(r'<a id="legal-source-url" href="([^"]+)"[^>]*>([^<]*)</a>', GUI_SRC)
    assert m, "#legal-source-url not found in the dashboard HTML"
    assert m.group(1) == SOURCE_CODE_URL
    assert html.unescape(m.group(2)) == SOURCE_CODE_URL
    footer = re.search(r'<footer id="legal-footer".*?</footer>', GUI_SRC, re.S)
    assert footer, "#legal-footer not found in the dashboard HTML"
    assert f'href="{SOURCE_CODE_URL}"' in footer.group(0)


def test_gui_html_copyright_literals_match():
    footer = re.search(r'<footer id="legal-footer".*?</footer>', GUI_SRC, re.S).group(0)
    assert f"<span>{LEGAL_COPYRIGHT}</span>" in footer
    panel_start = GUI_SRC.index('id="legalModal"')
    panel = GUI_SRC[panel_start:panel_start + 4000]
    assert f">{LEGAL_COPYRIGHT}<" in panel
    # No other wording of the copyright line anywhere in the GUI source.
    for m in re.finditer(r"Copyright \(C\) 2026 Axoltek[^<\"\n]*", GUI_SRC):
        assert m.group(0).rstrip(".") == LEGAL_COPYRIGHT, m.group(0)


def test_no_other_wording_of_the_attribution_in_gui():
    for m in re.finditer(r"Based on Axoltek[^<\"\n]*", GUI_SRC):
        assert m.group(0) == LEGAL_ATTRIBUTION, m.group(0)


# ----------------------------------------------------------------------------------------------
# Report footers (_legal_footer.*.j2)
# ----------------------------------------------------------------------------------------------

FOOTERS = ["_legal_footer.html.j2", "_legal_footer.md.j2"]


@pytest.mark.parametrize("name", FOOTERS)
def test_report_footer_uses_the_legal_global_not_literals(name):
    src = (TEMPLATES / name).read_text(encoding="utf-8")
    for key in ("attribution", "copyright", "source_url"):
        assert "{{ legal.%s }}" % key in src, f"{name} does not print legal.{key}"
    # The strings come only from the Jinja global, never a hard-coded copy.
    assert "Based on Axoltek" not in src
    assert "github.com/axoltek" not in src
    assert LEGAL_COPYRIGHT not in src


def test_renderer_exposes_template_globals():
    from axoltek.report.renderer import get_jinja_env

    assert get_jinja_env().globals["legal"] == TEMPLATE_GLOBALS


def _section_8_strings():
    """The NVD, FIRST EPSS and MITRE ATT&CK strings quoted in THIRD-PARTY-NOTICES.md section 8."""
    text = (REPO / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
    sec = re.search(r"^## 8\..*?(?=^## 9\.)", text, re.S | re.M)
    assert sec, "THIRD-PARTY-NOTICES.md section 8 not found"
    out = {}
    for label in ("NVD", "FIRST EPSS", "MITRE ATT&CK"):
        m = re.search(r"\*\*%s:\*\*\s*\"([^\"]+)\"" % re.escape(label), sec.group(0))
        assert m, f"section 8 no longer quotes the {label} string"
        out[label] = _ws(m.group(1))
    return out


@pytest.mark.parametrize("name", FOOTERS)
@pytest.mark.parametrize("lang", ["en", "es"])
def test_rendered_report_footer_carries_the_notices(name, lang):
    from axoltek.report.renderer import get_jinja_env

    tmpl = get_jinja_env().get_template(name)
    # t() returns the English default: the verbatim lines must not depend on the catalog.
    rendered = tmpl.render(t=lambda key, default="": default, lang=lang)
    flat = _ws(html.unescape(rendered))
    assert LEGAL_ATTRIBUTION in flat
    assert LEGAL_COPYRIGHT in flat
    assert SOURCE_CODE_URL in flat
    for label, verbatim in _section_8_strings().items():
        assert verbatim in flat, f"{name} footer lacks the verbatim {label} attribution"


# ----------------------------------------------------------------------------------------------
# D2-legal-attributions: DATA_ATTRIBUTIONS is the single source of THIRD-PARTY-NOTICES section 8
# ----------------------------------------------------------------------------------------------

from axoltek.legal import (  # noqa: E402
    CORE_DATA_SOURCES,
    DATA_ATTRIBUTIONS,
    DATA_SOURCE_ORDER,
    data_sources_used,
    source_keys_for_match,
)

_SECTION8_ITEM_RE = re.compile(r'^- \*\*([^*]+):\*\* "(.*)"$', re.M)


def _section_text(n: int) -> str:
    text = (REPO / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
    m = re.search(r"^## %d\..*?(?=^## %d\.)" % (n, n + 1), text, re.S | re.M)
    assert m, f"THIRD-PARTY-NOTICES.md section {n} not found"
    return m.group(0)


def test_data_attributions_shape():
    required = {"label", "kind", "status", "licence", "terms_url", "text"}
    for key, a in DATA_ATTRIBUTIONS.items():
        assert required <= set(a), key
        assert a["kind"] in ("data", "notice", "framework"), key
        assert a["status"] in ("confirmed", "verify"), key
        assert a["text"] and "\n" not in a["text"] and '"' not in a["text"], key
        assert a["terms_url"].startswith("https://"), key
        if a["kind"] == "framework":
            assert a.get("catalogue"), key
    for key in DATA_SOURCE_ORDER + CORE_DATA_SOURCES:
        assert DATA_ATTRIBUTIONS[key]["kind"] == "data", key
    assert {k for k, v in DATA_ATTRIBUTIONS.items() if v["kind"] == "data"} == set(DATA_SOURCE_ORDER)


def test_required_attributions_present():
    for key in ("nvd", "epss", "kev", "attack", "msrc", "osv", "osv-sources", "redhat", "ubuntu", "debian",
                "endoflife", "fw-pci-dss", "fw-aicpa-tsc", "fw-iso-27001", "fw-nz-privacy-act",
                "fw-mx-lfpdppp", "nz-govt"):
        assert key in DATA_ATTRIBUTIONS, key
    assert DATA_ATTRIBUTIONS["msrc"]["text"] == (
        "Source: Microsoft Security Response Center Security Update Guide. No endorsement by Microsoft.")
    assert "CC BY 4.0" in DATA_ATTRIBUTIONS["redhat"]["text"]
    assert "(MIT)" in DATA_ATTRIBUTIONS["endoflife"]["text"]
    for key in ("ubuntu", "debian", "alpine", "suse"):
        assert DATA_ATTRIBUTIONS[key]["status"] == "verify"
        assert "to be verified" in DATA_ATTRIBUTIONS[key]["text"]


def test_section_8_equals_data_attributions_byte_for_byte():
    sec = _section_text(8)
    items = _SECTION8_ITEM_RE.findall(sec)
    quoted = dict(items)
    assert len(quoted) == len(items), "duplicate label in section 8"
    # Every DATA_ATTRIBUTIONS string is quoted on one line, exactly, and section 8 quotes nothing else.
    assert quoted == {a["label"]: a["text"] for a in DATA_ATTRIBUTIONS.values()}
    for a in DATA_ATTRIBUTIONS.values():
        assert '- **%s:** "%s"' % (a["label"], a["text"]) in sec


@pytest.mark.parametrize("key", [k for k, v in DATA_ATTRIBUTIONS.items() if v["kind"] == "framework"])
def test_framework_attribution_equals_catalogue(key):
    import json

    a = DATA_ATTRIBUTIONS[key]
    path = REPO / "data" / "controls" / a["catalogue"]
    assert path.is_file(), path
    cat = json.loads(path.read_text(encoding="utf-8"))
    assert cat.get("attribution") == a["text"], f"{a['catalogue']} attribution differs from legal.{key}"


def test_dbip_notice_matches_the_map_notice():
    from axoltek.intel.geoip import ATTRIBUTION_NOTICE

    assert DATA_ATTRIBUTIONS["dbip"]["text"].rstrip(".") == ATTRIBUTION_NOTICE.rstrip(".")


def test_third_party_notices_sections_3_5_7_cover_the_new_sources():
    s3, s5, s7 = _section_text(3), _section_text(5), _section_text(7)
    for needle in ("MSRC CVRF", "OSV.dev", "Red Hat", "Ubuntu", "Debian", "endoflife.date"):
        assert needle in s3, needle
    for needle in ("ISO/IEC 27002", "61 criteria", "PCI DSS v4.0.1", "Privacy Act 2020", "LFPDPPP"):
        assert needle in s5, needle
    for needle in ("PCI Security Standards Council", "Canonical", "Red Hat", "Software in the Public Interest",
                   "Google (OSV.dev)"):
        assert needle in s7, needle
    text = (REPO / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
    assert "2026-11-28; check the upstream" in text


# ---- data_sources_used ------------------------------------------------------------------------

def _ids(rows):
    return [r["id"] for r in rows]


def test_data_sources_used_core_only_without_findings():
    rows = data_sources_used()
    assert _ids(rows) == ["nvd", "epss", "attack"]
    for r in rows:
        assert r["attribution"] == DATA_ATTRIBUTIONS[r["id"]]["text"]
        assert r["fetched_at"] is None


@pytest.mark.parametrize("match_source, expected", [
    ("nvd-banner", ("nvd",)), ("nvd-credentialed", ("nvd",)), ("msrc", ("msrc",)),
    ("endoflife.date", ("endoflife",)), ("hardening-rules", ()), ("winrm-patch", ()),
    ("osv:PyPI", ("osv", "osv-sources")), ("osv:Red Hat", ("osv", "osv-sources", "redhat")),
    ("osv:Ubuntu", ("osv", "osv-sources", "ubuntu")), ("OSV:Debian", ("osv", "osv-sources", "debian")),
    # The versioned forms the matchers actually emit (CREDENTIALED-DEPTH-DESIGN.md osv_ecosystem).
    ("osv:Debian:12", ("osv", "osv-sources", "debian")),
    ("osv:Ubuntu:22.04:LTS", ("osv", "osv-sources", "ubuntu")),
    ("osv:Ubuntu:Pro:22.04:LTS", ("osv", "osv-sources", "ubuntu")),
    ("osv:Red Hat:enterprise_linux:9", ("osv", "osv-sources", "redhat")),
    ("osv:AlmaLinux:9", ("osv", "osv-sources")),
    ("osv:Alpine:v3.20", ("osv", "osv-sources", "alpine")),
    ("osv:SUSE:SUSE Linux Enterprise Server 15 SP6", ("osv", "osv-sources", "suse")),
    ("osv:openSUSE:Leap 15.5", ("osv", "osv-sources", "suse")),
    ("", ()), (None, ()), ("bogus", ()),
])
def test_data_sources_used_follows_match_source(match_source, expected):
    assert source_keys_for_match(match_source) == expected
    rows = data_sources_used([{"match_source": match_source}])
    want = set(CORE_DATA_SOURCES) | set(expected)
    assert _ids(rows) == [k for k in DATA_SOURCE_ORDER if k in want]


def test_data_sources_used_kev_feeds_and_manifest():
    manifest = {"sources": {"msrc": {"fetched_at": "2026-11-01T00:00:00Z"}, "cisa_kev": {"fetched_at": 5}}}
    rows = data_sources_used([{"in_cisa_kev": True}, "not-a-dict", {"match_source": "msrc"}],
                             feeds=["endoflife", "dbip", "fw-pci-dss", "nope", 3], feed_manifest=manifest)
    assert _ids(rows) == ["nvd", "kev", "epss", "attack", "msrc", "endoflife"]
    by = {r["id"]: r for r in rows}
    assert by["msrc"]["fetched_at"] == "2026-11-01T00:00:00Z"
    assert by["kev"]["fetched_at"] is None  # non-string values are dropped
    assert by["msrc"]["licence"] == DATA_ATTRIBUTIONS["msrc"]["licence"]


def _osv_fetched(manifest):
    rows = data_sources_used([{"match_source": "osv:Debian:12"}], feed_manifest=manifest)
    return {r["id"]: r for r in rows}["osv"]["fetched_at"]


def test_osv_fetched_at_falls_back_to_newest_ecosystem_stamp():
    manifest = {"sources": {"osv": {"fetched_at": None, "ecosystems": {
        "Debian:12": {"fetched_at": "2026-11-02T00:00:00Z"},
        "Ubuntu:22.04:LTS": {"fetched_at": "2026-11-05T00:00:00Z"},
        "AlmaLinux:9": {"fetched_at": None}, "bad": "x"}}}}
    assert _osv_fetched(manifest) == "2026-11-05T00:00:00Z"
    manifest["sources"]["osv"]["fetched_at"] = "2026-11-01T00:00:00Z"  # top-level string wins
    assert _osv_fetched(manifest) == "2026-11-01T00:00:00Z"
    assert _osv_fetched({"sources": {"osv": {"ecosystems": {"Debian:12": {}}}}}) is None
    assert _osv_fetched({"sources": {"osv": {"ecosystems": ["x"]}}}) is None


# ---- footers render only the used sources --------------------------------------------------------

def _render_footer(name, model=None, lang="en", flat=True):
    from axoltek.report.renderer import get_jinja_env

    ctx = {"t": lambda key, default="": default, "lang": lang}
    if model is not None:
        ctx["model"] = model
    out = get_jinja_env().get_template(name).render(**ctx)
    return _ws(html.unescape(out)) if flat else out


@pytest.mark.parametrize("name", FOOTERS)
def test_footer_renders_only_used_sources(name):
    model = {"data_sources_used": data_sources_used([{"match_source": "osv:Red Hat:enterprise_linux:9"}])}
    flat = _render_footer(name, model)
    for key in ("nvd", "epss", "attack", "osv", "osv-sources", "redhat"):
        assert DATA_ATTRIBUTIONS[key]["text"] in flat, key
    for key in ("msrc", "endoflife", "ubuntu", "debian", "kev"):
        assert DATA_ATTRIBUTIONS[key]["text"] not in flat, key


@pytest.mark.parametrize("name", FOOTERS)
@pytest.mark.parametrize("model", [None, {}, {"data_sources_used": []}, {"data_sources_used": "x"},
                                   {"data_sources_used": {"msrc": "2026-11-01"}}])
def test_footer_without_usable_model_shows_core(name, model):
    flat = _render_footer(name, model)
    for key in CORE_DATA_SOURCES:
        assert DATA_ATTRIBUTIONS[key]["text"] in flat, key
    assert DATA_ATTRIBUTIONS["msrc"]["text"] not in flat


def test_markdown_footer_prints_the_verbatim_text_by_id():
    out = _render_footer("_legal_footer.md.j2", flat=False, model={"data_sources_used": [
        {"id": "attack", "attribution": "<b>injected</b>"}, {"id": "unknown", "attribution": "<i>x</i>"}]})
    assert DATA_ATTRIBUTIONS["attack"]["text"] in out  # "ATT&CK", not "ATT&amp;CK"
    assert "injected" not in out and "<i>" not in out


def test_html_footer_escapes_model_supplied_text():
    out = _render_footer("_legal_footer.html.j2", flat=False, model={"data_sources_used": [
        {"id": "x", "attribution": "<script>alert(1)</script>"}]})
    assert "<script>" not in out


def test_report_model_wires_data_sources_used(tmp_path):
    from axoltek.report.model import build_report_model

    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "assets").mkdir()
    (eng / "scope.json").write_text('{"engagementId": "ENG-D2", "inScopeCidrs": ["192.0.2.0/24"]}',
                                    encoding="utf-8")
    (eng / "findings" / "F-0001.md").write_text(
        "id: F-0001\ntitle: Outdated package\nseverity: High\nworkstream: network\n"
        "match_source: osv:Debian:12\n", encoding="utf-8")
    (eng / "findings" / "F-0002.md").write_text(
        "id: F-0002\ntitle: Product past end of life\nseverity: High\nworkstream: network\n"
        "match_source: endoflife.date\n", encoding="utf-8")
    model = build_report_model(eng, persist_lifecycle=False)
    assert {f.get("match_source") for f in model["findings"]} == {"osv:Debian:12", "endoflife.date"}
    ids = _ids(model["data_sources_used"])
    assert "debian" in ids
    assert ids == [k for k in DATA_SOURCE_ORDER
                   if k in {"nvd", "epss", "attack", "osv", "osv-sources", "debian", "endoflife"}]
    from axoltek.report.renderer import render_markdown_report
    md = render_markdown_report(model)
    assert DATA_ATTRIBUTIONS["debian"]["text"] in md
    assert DATA_ATTRIBUTIONS["msrc"]["text"] not in md

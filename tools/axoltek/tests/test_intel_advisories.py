# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""TI-1 tests: advisory parsing, explicit update with an injected fetcher, inventory matching and
the advisory-matches.json contract. No test touches the network."""

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.intel import advisories as adv
from axoltek.intel.advisories import (
    AdvisorySource,
    FeedError,
    build_advisory_matches,
    clean_text,
    extract_cves,
    extract_products,
    fence_for_llm,
    kev_product_key,
    load_index,
    load_sources,
    match_advisories,
    parse_feed_xml,
    parse_kev_json,
    product_vocabulary,
    update_advisories,
    write_advisory_matches,
)
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.cpe_match import NvdIndex

FIX = Path(__file__).parent / "fixtures" / "intel"
NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
RSS_SRC = AdvisorySource(id="cisa-advisories", name="CISA", publisher="CISA", kind="rss",
                         url="https://example.invalid/rss", verification="V")
ATOM_SRC = AdvisorySource(id="ncsc-nz", name="NCSC NZ", publisher="NCSC NZ", kind="rss",
                          url="https://example.invalid/atom", verification="V")
KEV_SRC = AdvisorySource(id="cisa-kev", name="KEV", publisher="CISA", kind="cisa_kev_json",
                         url="https://example.invalid/kev.json", verification="V")
VOCAB = product_vocabulary(adv.load_config())


def _inventory():
    return json.loads((FIX / "inventory.json").read_text())["hosts"]


def _cache(tmp_path: Path, sources=None) -> Path:
    c = tmp_path / "cache"
    c.mkdir()
    cfg = adv.load_config()
    cfg["sources"] = sources if sources is not None else [
        {"id": "cisa-kev", "kind": "cisa_kev_json", "url": "https://example.invalid/kev.json", "verification": "V"},
        {"id": "cisa-advisories", "kind": "rss", "url": "https://example.invalid/rss", "verification": "V"},
        {"id": "ncsc-nz", "kind": "rss", "url": "https://example.invalid/atom", "verification": "V"},
        {"id": "broken", "kind": "rss", "url": "https://example.invalid/broken", "verification": "S"},
        {"id": "off", "kind": "rss", "url": "https://example.invalid/off", "enabled": False},
    ]
    (c / "advisory-sources.json").write_text(json.dumps(cfg), encoding="utf-8")
    shutil.copy(FIX / "kev_previous.json", c / "cisa_kev.json")
    shutil.copytree(FIX / "nvd", c / "nvd")
    return c


def _fake_fetcher(calls):
    mapping = {
        "https://example.invalid/kev.json": (FIX / "kev_current.json").read_bytes(),
        "https://example.invalid/rss": (FIX / "cisa_advisories_rss.xml").read_bytes(),
        "https://example.invalid/atom": (FIX / "ncsc_atom.xml").read_bytes(),
    }

    def fetch(url):
        calls.append(url)
        if url not in mapping:
            raise OSError("simulated network failure")
        return mapping[url]
    return fetch


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("tests must never touch the network")
    monkeypatch.setattr("urllib.request.urlopen", boom)


# ----------------------------------------------------------------------------- extraction

def test_extract_cves_normalises_and_dedupes():
    assert extract_cves("cve-2021-41773, CVE-2021-41773 and CVE-2026-1234567 but not CVE-21-1") == [
        "CVE-2021-41773", "CVE-2026-1234567"]


def test_extract_products_word_boundaries():
    assert "apache:http_server" in extract_products("Patch Apache HTTP Server now", VOCAB)
    assert "fortinet:fortios" in extract_products("FortiOS SSL-VPN", VOCAB)
    assert extract_products("supernginxed", VOCAB) == []


def test_clean_text_strips_markup_and_caps_length():
    assert clean_text("<p>Hello&nbsp;<b>world</b></p>") == "Hello world"
    assert clean_text("&lt;script&gt;alert(1)&lt;/script&gt; ok") == "alert(1) ok"
    assert len(clean_text("x" * 5000, 100)) == 100


def test_parse_rss_items():
    items = parse_feed_xml((FIX / "cisa_advisories_rss.xml").read_bytes(), RSS_SRC, VOCAB)
    assert len(items) == 3
    a = items[0]
    assert a["cves"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert "apache:http_server" in a["products"]
    assert a["published"] == "2026-11-16T10:00:00Z"
    assert a["url"].startswith("https://www.cisa.gov/")
    assert a["advisory_id"].startswith("cisa-advisories:") and a["verification"] == "V"
    assert "<b>" not in a["summary"]


def test_parse_rss_untrusted_text_is_data():
    items = parse_feed_xml((FIX / "cisa_advisories_rss.xml").read_bytes(), RSS_SRC, VOCAB)
    hostile = items[1]
    assert hostile["url"] == ""  # javascript: link dropped
    assert hostile["injection_markers"]  # flagged, not obeyed
    assert hostile["products"] == ["openbsd:openssh"]
    fenced, nonce = fence_for_llm(hostile, nonce="abc123")
    assert fenced.startswith('<untrusted_evidence nonce="abc123">')
    assert fenced.rstrip().endswith('</untrusted_evidence nonce="abc123">')


def test_parse_atom_items():
    items = parse_feed_xml((FIX / "ncsc_atom.xml").read_bytes(), ATOM_SRC, VOCAB)
    assert len(items) == 2
    assert items[0]["cves"] == ["CVE-2026-11111"]
    assert "fortinet:fortios" in items[0]["products"]
    assert items[0]["url"] == "https://www.ncsc.govt.nz/alerts/fixture-fortios"
    assert items[1]["published"] == "2026-11-14T00:00:00Z" and items[1]["cves"] == []


def test_parse_refuses_dtd_and_malformed():
    with pytest.raises(FeedError):
        parse_feed_xml((FIX / "malicious_dtd.xml").read_bytes(), RSS_SRC, VOCAB)
    with pytest.raises(FeedError):
        parse_feed_xml(b"<rss><channel><item>", RSS_SRC, VOCAB)


def test_parse_kev_json():
    items = parse_kev_json((FIX / "kev_current.json").read_bytes(), KEV_SRC, VOCAB)
    by = {i["cves"][0]: i for i in items}
    assert by["CVE-2021-41773"]["kev"] is True
    assert by["CVE-2021-41773"]["products"] == ["apache:http_server"]
    assert by["CVE-2021-44228"]["products"] == ["apache:log4j"]  # not mis-mapped to httpd
    assert by["CVE-2024-6387"]["products"] == ["openbsd:openssh"]
    assert by["CVE-2021-41773"]["kev_due_date"] == "2026-12-07T00:00:00Z"
    with pytest.raises(FeedError):
        parse_kev_json(b'{"nope": 1}', KEV_SRC, VOCAB)
    with pytest.raises(FeedError):
        parse_kev_json(b"not json", KEV_SRC, VOCAB)


def test_kev_product_key_fallback():
    assert kev_product_key("Progress", "MOVEit Transfer", VOCAB) == "progress:moveit_transfer"
    assert kev_product_key("Some Vendor", "Odd Product", {}) == "some_vendor:odd_product"


def test_shipped_sources_config_is_valid():
    srcs = load_sources()
    ids = {s.id for s in srcs}
    assert {"cisa-kev", "cisa-advisories", "ncsc-nz", "asd-acsc", "cccs", "ncsc-uk", "gtig-blog"} <= ids
    assert all(s.url.startswith("https://") for s in srcs)
    assert all(s.verification in ("V", "S", "U") for s in srcs)


# ----------------------------------------------------------------------------- update

def test_update_is_explicit_and_uses_injected_fetcher(tmp_path):
    c = _cache(tmp_path)
    calls = []
    res = update_advisories(c, fetcher=_fake_fetcher(calls), now=NOW)
    assert "https://example.invalid/off" not in calls  # disabled source never fetched
    assert res["sources"]["off"]["status"] == "disabled"
    assert res["sources"]["broken"]["status"] == "error"
    assert res["sources"]["cisa-advisories"]["status"] == "ok"
    assert (c / "advisories" / "raw" / "cisa-advisories.xml").exists()
    assert (c / "advisories" / "raw" / "cisa-kev.json").exists()
    idx = load_index(c)
    assert idx["fetched_at"] == "2026-11-18T12:00:00Z" and idx["items"]
    manifest = json.loads((c / "manifest.json").read_text())
    assert manifest["sources"]["advisories"]["fetched_at"] == "2026-11-18T12:00:00Z"
    # KEV catalogue untouched unless refresh requested
    assert json.loads((c / "cisa_kev.json").read_text())["catalogVersion"] == "2026.11.10"


def test_update_refresh_kev_snapshots_previous(tmp_path):
    from axoltek.intel.kev_delta import delta_from_cache
    c = _cache(tmp_path)
    update_advisories(c, fetcher=_fake_fetcher([]), now=NOW, refresh_kev_catalog=True,
                      source_ids=["cisa-kev"])
    assert json.loads((c / "cisa_kev.json").read_text())["catalogVersion"] == "2026.11.17"
    d = delta_from_cache(c)
    assert d.baseline_present and "CVE-2021-41773" in d.added_cves


def test_update_preserves_first_seen_on_refetch(tmp_path):
    c = _cache(tmp_path)
    update_advisories(c, fetcher=_fake_fetcher([]), now=NOW, source_ids=["cisa-advisories"])
    first = {i["advisory_id"]: i["first_seen"] for i in load_index(c)["items"]}
    update_advisories(c, fetcher=_fake_fetcher([]), now=NOW + timedelta(days=1), source_ids=["cisa-advisories"])
    second = {i["advisory_id"]: i["first_seen"] for i in load_index(c)["items"]}
    assert first == second


def test_update_all_failures_keeps_previous_timestamp(tmp_path):
    c = _cache(tmp_path, sources=[{"id": "x", "kind": "rss", "url": "https://example.invalid/none"}])
    res = update_advisories(c, fetcher=_fake_fetcher([]), now=NOW)
    assert res["sources"]["x"]["status"] == "error" and res["fetched_at"] is None
    assert not (c / "manifest.json").exists() or "advisories" not in json.loads(
        (c / "manifest.json").read_text()).get("sources", {})


def test_default_fetcher_refuses_plain_http():
    with pytest.raises(FeedError):
        adv.default_fetcher("http://example.invalid/feed")


# ----------------------------------------------------------------------------- matching

def test_match_version_range_and_product_name():
    items = parse_feed_xml((FIX / "cisa_advisories_rss.xml").read_bytes(), RSS_SRC, VOCAB)
    nvd = NvdIndex.from_dir(FIX / "nvd")
    kev = CisaKevCatalog.from_file(FIX / "kev_current.json")
    out = match_advisories(items, _inventory(), kev=kev, nvd=nvd, now=NOW, window_days=30)
    by_title = {o["title"][:6]: o for o in out}
    apache = by_title["Apache"]
    # 2.4.49 is inside the NVD range; 2.4.57 is not but shares the product name
    assert apache["matched_assets"] == ["10.0.0.20", "203.0.113.10"]
    bases = {d["asset"]: d["basis"] for d in apache["match_details"]}
    assert bases == {"203.0.113.10": "cve_version_range", "10.0.0.20": "product_name"}
    assert apache["kev"] is True and apache["due_by"] == "2026-12-07T00:00:00Z"
    assert apache["status"] == "open" and apache["verification"] == "V"
    assert apache["counter_ids"] == ["C02"]
    # Old advisory falls outside the 30-day window
    assert all("Exchange" not in o["title"] for o in out)
    # OpenSSH advisory (no CVE) matches by product name, and its injection text did not change status
    ssh = by_title["OpenSS"]
    assert ssh["status"] == "open" and ssh["injection_markers"]
    assert "10.0.0.5" in ssh["matched_assets"]
    assert any(d["never_auto_touch"] for d in ssh["match_details"] if d["asset"] == "10.0.0.5")


def test_match_statuses_and_window():
    items = parse_feed_xml((FIX / "ncsc_atom.xml").read_bytes(), ATOM_SRC, VOCAB)
    out = match_advisories(items, _inventory(), now=NOW, window_days=None,
                           mitigated=[items[1]["advisory_id"]])
    st = {o["title"][:8]: o["status"] for o in out}
    assert st["Critical"] == "not_affected"  # no FortiOS in inventory
    assert st["Agentic "] == "mitigated"
    for o in out:
        assert set(o) >= {"advisory_id", "source", "title", "published", "url", "cves", "products",
                          "matched_assets", "kev", "due_by", "status", "verification"}
        assert o["status"] in ("open", "mitigated", "not_affected")


def test_match_empty_inventory_never_crashes():
    items = parse_feed_xml((FIX / "ncsc_atom.xml").read_bytes(), ATOM_SRC, VOCAB)
    out = match_advisories(items, [], now=NOW)
    assert all(o["matched_assets"] == [] for o in out)


def test_write_contract_end_to_end(tmp_path):
    c = _cache(tmp_path)
    update_advisories(c, fetcher=_fake_fetcher([]), now=NOW)
    eng = tmp_path / "engagement"
    (eng / "assets").mkdir(parents=True)
    shutil.copy(FIX / "inventory.json", eng / "assets" / "inventory.json")
    p = write_advisory_matches(eng, cache_dir=c, now=NOW + timedelta(hours=2))
    assert p == eng / "intel" / "advisory-matches.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["generated_at"] == "2026-11-18T14:00:00Z"
    assert data["stale"] is False and data["inventory_assessed"] is True
    assert isinstance(data["items"], list) and data["items"]
    assert data["items"][0]["status"] == "open"  # open first
    # KEV advisories newer than the window cut-off are included and flagged
    assert any(i["source"] == "cisa-kev" and i["kev"] for i in data["items"])
    # 2 days later the advisory cache is stale (>24 h) but the file is still produced
    data2 = build_advisory_matches(eng, cache_dir=c, now=NOW + timedelta(days=2))
    assert data2["stale"] is True and data2["intel_freshness"]["status"] == "stale"


def test_contract_without_cache_or_inventory(tmp_path):
    data = build_advisory_matches(tmp_path / "eng", cache_dir=tmp_path / "nocache", now=NOW)
    assert data["items"] == [] and data["stale"] is True and data["inventory_assessed"] is False


def test_cli_requires_an_action(capsys):
    with pytest.raises(SystemExit):
        adv.main([])


def test_parse_refuses_utf16_encoded_dtd():
    raw = (FIX / "malicious_dtd.xml").read_bytes().decode("utf-8-sig")
    raw = raw.replace('encoding="UTF-8"', 'encoding="UTF-16"')
    with pytest.raises(FeedError):
        parse_feed_xml(raw.encode("utf-16"), RSS_SRC, VOCAB)


def test_redirect_to_plain_http_refused():
    import urllib.request
    h = adv._HttpsOnlyRedirect()
    req = urllib.request.Request("https://example.invalid/feed")
    with pytest.raises(FeedError):
        h.redirect_request(req, None, 302, "Found", {}, "http://example.invalid/feed")

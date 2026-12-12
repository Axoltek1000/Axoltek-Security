# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Rep-1..Rep-4 report sections: AI-Adversary Readiness, advisories, audience variants and
trends. Built from fixtures under tests/fixtures/report/; never touches the network."""

import base64
import hashlib
import json
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.report import ai_readiness as air
from axoltek.report.model import build_report_model
from axoltek.report.renderer import (
    build_report_variants,
    compute_script_sha256,
    render_html_report,
    render_markdown_report,
    render_variant,
    _report_translator,
)

FIX = Path(__file__).parent / "fixtures" / "report"
TEMPLATES = Path(__file__).resolve().parents[1] / "report" / "templates"
LOCALES = Path(__file__).resolve().parents[1] / "locales"
NOW = datetime.now(timezone.utc)


def _eng(tmp_path: Path, findings=None, scope_extra=None) -> Path:
    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "assets").mkdir()
    scope = {"engagementId": "ENG-AIR", "companyName": "Air Test Ltd", "inScopeCidrs": ["10.50.20.0/24"]}
    scope.update(scope_extra or {})
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (eng / "assets" / "inventory.json").write_text(json.dumps(
        [{"ip": "10.50.20.40", "hostname": "gw01.corp.example.internal", "ports": [443]}]), encoding="utf-8")
    for name, lines in (findings if findings is not None else _default_findings()).items():
        (eng / "findings" / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return eng


def _default_findings():
    return {
        "F-0001.md": ["id: F-0001", "title: Kerberoastable service accounts", "severity: High", "workstream: identity",
                      "check_id: ad-kerberoasting-exposure", "asset_key: corp.example.internal",
                      "mitre_attack: T1558.003 (Kerberoasting)", "assets: gw01.corp.example.internal",
                      "remediation: Move service accounts to gMSA. Then rotate passwords."],
        "F-0002.md": ["id: F-0002", "title: Verbose stack trace on login API", "severity: Medium", "workstream: web",
                      "check_id: web-verbose-error", "asset_key: app1"],
        "F-0003.md": ["id: F-0003", "title: Something unrelated", "severity: Low", "workstream: misc",
                      "counter_ids: C19", "check_id: misc-1", "asset_key: x"],
    }


def _put(eng: Path, rel: str, fixture: str, **subst):
    text = (FIX / fixture).read_text(encoding="utf-8")
    for k, v in subst.items():
        text = text.replace(k, v)
    dest = eng / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")


def _csp_hash(html: str) -> str:
    m = re.search(r"script-src 'sha256-([A-Za-z0-9+/=]+)'", html)
    return m.group(1) if m else ""


# ---------------------------------------------------------------- absent contracts
def test_model_without_optional_contracts_is_not_assessed(tmp_path):
    eng = _eng(tmp_path)
    m = build_report_model(eng)
    assert "section_errors" not in m
    assert m["advisories"]["assessed"] is False
    r = m["ai_readiness"]
    assert len(r["rows"]) == 21 and len(r["layers"]) == 5
    assert r["tempo"]["provenance"] == "not_assessed"
    l5 = r["layers"][4]
    assert l5["verdict"] in ("not_scored", "not_assessed")  # never "unlikely" without telemetry
    assert r["telemetry"]["present"] is False
    assert all(d["status"] != "ready" for d in r["detection_readiness"])
    # lifecycle persisted for a real engagement
    assert (eng / "lifecycle" / "triage.json").exists()
    assert m["lifecycle"]["persisted"] is True
    f1 = next(f for f in m["findings"] if f["id"] == "F-0001")
    assert f1["lifecycle_state"] == "open" and len(f1["fingerprint"]) == 16
    html = render_html_report(m)
    for marker in ('id="advisories"', 'id="ai-readiness"', 'id="remediation-trends"',
                   'id="ai-counter-matrix"', 'id="detection-readiness"'):
        assert marker in html
    assert "Not assessed: no advisory matches" in html
    assert _csp_hash(html) == compute_script_sha256(html)


def test_demo_mode_never_persists_lifecycle(tmp_path):
    eng = _eng(tmp_path)
    m = build_report_model(eng, demo_mode=True)
    assert m["lifecycle"]["persisted"] is False
    assert not (eng / "lifecycle").exists()
    assert m["findings"][0]["lifecycle_state"] == "open"


# ---------------------------------------------------------------- counter mapping
def test_counter_mapping_rules():
    rows = air.load_counter_matrix()["rows"]
    assert [r["id"] for r in rows] == [f"C{i:02d}" for i in range(1, 22)]
    assert {r["mandiant_layer"] for r in rows} == {1, 2, 3, 4, 5}
    assert "C08" in air.map_finding({"mitre_attack": "T1558.003 Kerberoasting", "title": "x"}, rows)
    assert "C08" in air.map_finding({"check_id": "ad-dcsync-rights", "title": "x"}, rows)
    assert "C04" in air.map_finding({"title": "Verbose stack trace on login API"}, rows)
    assert air.map_finding({"counter_ids": "C19, C99", "title": "nothing"}, rows) == ["C19"]
    assert "C02" in air.map_finding({"title": "x", "in_cisa_kev": True}, rows)
    assert air.map_finding({"title": "plain text"}, rows) == []
    # keyword match is whole-word: "dmarcish" must not match "dmarc"
    assert "C15" not in air.map_finding({"title": "dmarcish"}, rows)


def test_layers_and_rows_reflect_open_findings(tmp_path):
    eng = _eng(tmp_path)
    m = build_report_model(eng)
    rows = {r["id"]: r for r in m["ai_readiness"]["rows"]}
    assert rows["C08"]["status"] == "gap"
    assert rows["C04"]["status"] == "partial"  # Medium only
    assert rows["C19"]["status"] == "partial"  # explicit counter_ids, Low
    layer3 = m["ai_readiness"]["layers"][2]
    assert layer3["verdict"] == "likely" and "C08" in layer3["gap_rows"]


def test_closed_findings_do_not_count(tmp_path):
    eng = _eng(tmp_path)
    build_report_model(eng)
    from axoltek.lifecycle.store import TriageStore, fingerprint
    st = TriageStore.load(eng)
    fp = fingerprint("ad-kerberoasting-exposure", "corp.example.internal")
    st.transition(fp, "false_positive", by="analyst")
    st.save(eng)
    m = build_report_model(eng)
    rows = {r["id"]: r for r in m["ai_readiness"]["rows"]}
    assert rows["C08"]["status"] != "gap"


# ---------------------------------------------------------------- telemetry gate (row 21)
def test_detection_layer_scored_only_when_prereqs_pass(tmp_path):
    eng = _eng(tmp_path, findings={})
    (eng / "assets" / "call-home-telemetry.json").write_text(json.dumps({"connections": [], "processes": {}}), encoding="utf-8")
    m = build_report_model(eng)
    assert m["ai_readiness"]["layers"][4]["verdict"] == "not_scored"
    assert m["ai_readiness"]["layers"][4]["reason"] == "telemetry_missing"

    _put(eng, "findings/telemetry-prereqs.json", "telemetry-prereqs.json")
    m = build_report_model(eng)
    assert m["ai_readiness"]["telemetry"]["all_pass"] is True
    assert m["ai_readiness"]["layers"][4]["verdict"] == "unlikely"
    ready = {d["domain"]: d["status"] for d in m["ai_readiness"]["detection_readiness"]}
    assert ready["identity"] == "ready"

    data = json.loads((eng / "findings" / "telemetry-prereqs.json").read_text(encoding="utf-8"))
    data["checks"][0]["status"] = "fail"
    (eng / "findings" / "telemetry-prereqs.json").write_text(json.dumps(data), encoding="utf-8")
    m = build_report_model(eng)
    assert m["ai_readiness"]["layers"][4]["verdict"] == "not_scored"
    assert m["ai_readiness"]["layers"][4]["reason"] == "telemetry_failing"
    ready = {d["domain"]: d for d in m["ai_readiness"]["detection_readiness"]}
    assert ready["identity"]["status"] == "not_scored" and "TEL-AUDITPOL-4662" in ready["identity"]["failing"]


# ---------------------------------------------------------------- tempo
def test_tempo_measured_beats_estimate_and_estimate_is_labelled(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "assets/tempo-estimate.json", "tempo-estimate.json")
    m = build_report_model(eng)
    tp = m["ai_readiness"]["tempo"]
    assert tp["provenance"] == "estimate" and tp["total_minutes"] == 600.0 and tp["verdict"] == "outside"
    html = render_html_report(m)
    assert "Operator estimate - not measured" in html
    _put(eng, "findings/tempo.json", "tempo.json")
    tp = build_report_model(eng)["ai_readiness"]["tempo"]
    assert tp["provenance"] == "measured" and tp["total_minutes"] == 36.0 and tp["verdict"] == "partial"


# ---------------------------------------------------------------- Rep-2 advisories
def test_advisories_rows_escaping_and_banners(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "intel/advisory-matches.json", "advisory-matches.json", __GENERATED_AT__=NOW.isoformat())
    _put(eng, "intel/kev-emergency.json", "kev-emergency.json")
    m = build_report_model(eng)
    adv = m["advisories"]
    assert adv["assessed"] and adv["freshness"] == "current"
    assert [r["advisory_id"] for r in adv["rows"]] == ["ADV-HARNESS-1", "ADV-HARNESS-2"]
    assert adv["unmatched_count"] == 1
    r1 = adv["rows"][0]
    assert r1["url"] is None  # javascript: dropped
    assert r1["cves"] == ["CVE-2026-11111"] and r1["overdue"] is True and r1["action"] == "patch_kev"
    assert "\n" not in r1["title"]
    assert adv["rows"][1]["verification"] == "U" and adv["has_unverified"]
    assert adv["kev_overdue"] == 1 and adv["kev_open"] == 1

    html = render_html_report(m)
    assert "<img src=x onerror=alert(7)>" not in html
    assert "&lt;/script&gt;&lt;img src=x onerror=alert(7)&gt;" in html
    assert 'href="javascript:' not in html
    assert html.count("<script") == 1 and html.count("</script") == 1
    assert _csp_hash(html) == compute_script_sha256(html)
    assert "unverified" in html
    md = render_markdown_report(m)
    assert not any(re.match(r"^\s{0,3}#{1,6}\s*INJECTED", ln) for ln in md.splitlines())
    assert "<img src=x" not in md
    assert "\\| pipe" in md  # table cell pipe escaped


@pytest.mark.parametrize("age_hours,stale,expected,banner", [
    (2, False, "current", None),
    (2, True, "stale", "Threat intelligence may be stale."),
    (30, False, "stale", "Threat intelligence may be stale."),
    (200, False, "not_current", "Threat intelligence is NOT current."),
])
def test_advisory_staleness(tmp_path, age_hours, stale, expected, banner):
    eng = _eng(tmp_path)
    _put(eng, "intel/advisory-matches.json", "advisory-matches.json",
         __GENERATED_AT__=(NOW - timedelta(hours=age_hours)).isoformat())
    if stale:
        p = eng / "intel" / "advisory-matches.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["stale"] = True
        p.write_text(json.dumps(d), encoding="utf-8")
    m = build_report_model(eng)
    assert m["advisories"]["freshness"] == expected
    html = render_html_report(m)
    if banner:
        assert banner in html
    else:
        assert "NOT current" not in html and "may be stale" not in html


def test_unreadable_contract_files_never_crash(tmp_path):
    eng = _eng(tmp_path)
    for rel in ("intel/advisory-matches.json", "intel/kev-emergency.json", "findings/telemetry-prereqs.json",
                "findings/ai-config-scan.json", "findings/tempo.json"):
        p = eng / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{broken", encoding="utf-8")
    m = build_report_model(eng)
    assert "section_errors" not in m
    assert m["advisories"]["assessed"] is False
    render_html_report(m)
    render_markdown_report(m)


# ---------------------------------------------------------------- demo isolation
def test_synthetic_contract_data_never_reaches_real_report(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "findings/ai-config-scan.json", "ai-config-scan.synthetic.json")
    m = build_report_model(eng)
    assert m["ai_readiness"]["ai_config_scan"]["present"] is False
    assert m["ai_readiness"]["ai_config_scan"]["mcp_wildcard"] is None
    html = render_html_report(m)
    assert "DEMO-SYNTH-PATH-4242" not in html and "wildcard MCP tool permissions detected" not in html
    md = build_report_model(eng, demo_mode=True)
    assert md["ai_readiness"]["ai_config_scan"]["mcp_wildcard"] is True


def test_real_ai_config_scan_feeds_c14(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "findings/ai-config-scan.json", "ai-config-scan.json")
    m = build_report_model(eng)
    rows = {r["id"]: r for r in m["ai_readiness"]["rows"]}
    assert rows["C14"]["status"] == "gap" and m["ai_readiness"]["ai_config_scan"]["items"] == 1


# ---------------------------------------------------------------- Rep-3 variants
def test_variants_render_masked_scriptless(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "intel/advisory-matches.json", "advisory-matches.json", __GENERATED_AT__=NOW.isoformat())
    _put(eng, "intel/kev-emergency.json", "kev-emergency.json")
    paths = build_report_variants(eng, air.parse_variants("all"))
    names = sorted(p.name for p in paths)
    assert names == ["variant-board.html", "variant-insurer.html", "variant-itadmin.html",
                     "variant-itadmin.md", "variant-regulator.html"]
    for p in paths:
        text = p.read_text(encoding="utf-8")
        assert "gw01.corp.example.internal" not in text, p.name  # masked by default
        assert "<img src=x onerror" not in text
        if p.suffix == ".html":
            assert "<script" not in text
            assert "default-src 'none'" in text
    board = (eng / "report" / "variant-board.html").read_text(encoding="utf-8")
    assert "Approve emergency patching" in board
    it = (eng / "report" / "variant-itadmin.md").read_text(encoding="utf-8")
    assert it.count("- [ ]") >= 2 and "HOST-01" in it
    ins = (eng / "report" / "variant-insurer.html").read_text(encoding="utf-8")
    assert "Gap evidenced" in ins and "INS-05" in ins
    reg = (eng / "report" / "variant-regulator.html").read_text(encoding="utf-8")
    assert "Auditor evidence pack not built yet" in reg


def test_full_disclosure_keeps_names_and_demo_banner(tmp_path):
    eng = _eng(tmp_path, scope_extra={"reporting": {"credentialDisclosure": "full"}})
    model = build_report_model(eng, demo_mode=True)
    html = render_variant(model, "itadmin")
    assert "DEMO DATA" in html
    paths = build_report_variants(eng, ["board"], demo_mode=True)
    assert "DEMO DATA" in paths[0].read_text(encoding="utf-8")


def test_parse_variants():
    assert air.parse_variants(None) == []
    assert air.parse_variants("board, itadmin,board") == ["board", "itadmin"]
    assert air.parse_variants("all") == list(air.VARIANTS)
    with pytest.raises(ValueError):
        air.parse_variants("ceo")
    with pytest.raises(ValueError):
        render_variant({}, "nope")


def test_cli_render_variant_flag(tmp_path, monkeypatch, capsys):
    from axoltek.report import cli
    eng = _eng(tmp_path)
    monkeypatch.setattr("sys.argv", ["cli", "render", str(eng), "--variant", "board,itadmin"])
    cli.main()
    out = capsys.readouterr().out
    assert "variant-board.html" in out and "variant-itadmin.md" in out
    assert (eng / "report" / "posture-report.html").exists()
    monkeypatch.setattr("sys.argv", ["cli", "render", str(eng), "--variant", "bogus"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2


# ---------------------------------------------------------------- Rep-4 trends + radar
def test_trend_svg_and_history(tmp_path):
    from axoltek.report.charts import build_trend_svg, build_layer_radar_svg
    assert build_trend_svg([("2026-11-01", 50)], "x") == ""
    svg = build_trend_svg([("2026-11-01", 50), ("2026-11-08", 75.5), ("2026-11-15", None)], "SLA <b>", "%", 100)
    assert svg.startswith("<svg") and "<polyline" in svg and "SLA &lt;b&gt;" in svg and "<script" not in svg
    assert build_layer_radar_svg([{"layer": 1, "title": "x", "indicative_score": None}]) == ""
    radar = build_layer_radar_svg([{"layer": i, "title": f"L{i}", "indicative_score": 2.5} for i in range(1, 6)])
    assert "<polygon" in radar and "Mandiant" in radar

    eng = _eng(tmp_path)
    hist = [{"at": "2026-10-01T00:00:00+00:00", "open": 9, "sla_compliance_pct": 40.0, "mttr_days": 20.0},
            {"at": "2026-10-15T00:00:00+00:00", "open": 6, "sla_compliance_pct": 60.0, "mttr_days": 12.0}]
    (eng / "lifecycle").mkdir()
    (eng / "lifecycle" / "metrics-history.json").write_text(json.dumps({"snapshots": hist}), encoding="utf-8")
    m = build_report_model(eng)
    assert len(m["trends"]["points"]) == 3
    assert m["trends"]["delta"]["open"] == -3
    html = render_html_report(m)
    assert "<polyline" in html
    md = render_markdown_report(m)
    assert "2026-10-01" in md


def test_maturity_radar_renders_with_data(tmp_path):
    eng = _eng(tmp_path)
    m = build_report_model(eng)
    assert any(v["status"] == "assessed" for v in m["maturity_scorecard"].values())
    html = render_html_report(m)
    i = html.find("Maturity Radar")
    assert i > 0
    seg = html[i:i + 20000]
    assert "<svg" in seg and "<polygon" in seg and "No maturity data available" not in seg


def test_bom_finding_files_are_parsed(tmp_path):
    eng = _eng(tmp_path, findings={})
    (eng / "findings" / "F-0100.md").write_bytes(
        b"\xef\xbb\xbfid: F-0100\ntitle: BOM finding\nseverity: High\nworkstream: identity\n")
    m = build_report_model(eng)
    assert [f["id"] for f in m["findings"]] == ["F-0100"]


# ---------------------------------------------------------------- i18n catalogue
def test_new_template_keys_are_in_english_catalogue():
    from axoltek.i18n import CATALOG
    en = json.loads((LOCALES / "en.json").read_text(encoding="utf-8"))
    pat = re.compile(r't\("([a-z_.0-9]+)",\s*"((?:[^"\\]|\\.)*)"\)')
    files = ["_ai_exec.html.j2", "_ai_tech.html.j2", "_ai_sections.md.j2", "variant_base.html.j2",
             "variant_board.html.j2", "variant_regulator.html.j2", "variant_insurer.html.j2",
             "variant_itadmin.html.j2", "variant_itadmin.md.j2"]
    for f in files:
        for key, default in pat.findall((TEMPLATES / f).read_text(encoding="utf-8")):
            if key in CATALOG:
                continue
            assert key in en, f"{f}: {key} missing from locales/en.json"
    for k in en:
        if not k.startswith("_"):
            # en.json is merged into CATALOG at import (integration pass); compare against the core keys.
            from axoltek.i18n import CORE_CATALOG_KEYS
            assert k not in CORE_CATALOG_KEYS, f"{k} duplicates a core CATALOG key"
    t = _report_translator("fr")
    # air.* keys are now translated in every locale; English fallback is still exercised
    # with a key no locale defines.
    assert t("air.verdict_likely") and t("air.verdict_likely") != "air.verdict_likely"
    assert not t("air.verdict_likely").startswith("Likely yes")
    t("zz.nonexistent_key_for_fallback_test")  # a key no locale defines must not raise
    assert t("rem.title") == "Plan de remédiation"  # core catalogue unchanged


# ---------------------------------------------------------------- review fixes
def test_freshness_uses_intel_cache_age_not_match_time(tmp_path):
    """advisory-matches.json generated just now from a 10-day-old cache is NOT current."""
    eng = _eng(tmp_path)
    _put(eng, "intel/advisory-matches.json", "advisory-matches.json", __GENERATED_AT__=NOW.isoformat())
    p = eng / "intel" / "advisory-matches.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["intel_freshness"] = {"fetched_at": (NOW - timedelta(days=10)).isoformat(), "status": "not_current",
                            "age_hours": 240.0, "stale": True}
    p.write_text(json.dumps(d), encoding="utf-8")
    m = build_report_model(eng)
    assert m["advisories"]["freshness"] == "not_current"
    assert m["advisories"]["age_hours"] >= 240.0
    html = render_html_report(m)
    assert "Threat intelligence is NOT current." in html
    # status "missing" also never claims current
    d["intel_freshness"] = {"status": "missing"}
    p.write_text(json.dumps(d), encoding="utf-8")
    assert air.build_advisories(eng)["freshness"] == "not_current"


def test_kev_items_no_longer_detected_are_labelled_not_counted(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "intel/kev-emergency.json", "kev-emergency.json")
    p = eng / "intel" / "kev-emergency.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["items"][0]["still_detected"] = False
    p.write_text(json.dumps(d), encoding="utf-8")
    m = build_report_model(eng)
    adv = m["advisories"]
    assert adv["kev_open"] == 0 and adv["kev_overdue"] == 0
    kev = {r["cve"]: r for r in adv["kev_rows"]}
    assert kev["CVE-2026-11111"]["still_detected"] is False and kev["CVE-2026-11111"]["hours_left"] is None
    assert not any(dd["kind"] == "kev" for dd in air.build_board(m)["decisions"])
    assert not any(i["kind"] == "kev" for i in air.build_itadmin(m))
    assert m["lifecycle"]["metrics"]["kev_exposure_window_hours_max"] is None
    assert "no longer detected" in render_html_report(m)


def test_product_name_match_is_labelled_confirm_version(tmp_path):
    eng = _eng(tmp_path)
    _put(eng, "intel/advisory-matches.json", "advisory-matches.json", __GENERATED_AT__=NOW.isoformat())
    p = eng / "intel" / "advisory-matches.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["items"][1]["match_details"] = [{"asset": "10.50.20.45", "basis": "product_name"}]
    p.write_text(json.dumps(d), encoding="utf-8")
    m = build_report_model(eng)
    rows = {r["advisory_id"]: r for r in m["advisories"]["rows"]}
    assert rows["ADV-HARNESS-2"]["confirm_version"] is True
    assert rows["ADV-HARNESS-1"]["confirm_version"] is False
    assert "confirm the installed version" in render_markdown_report(m)


def test_dry_run_does_not_persist_lifecycle(tmp_path):
    eng = _eng(tmp_path)
    m = build_report_model(eng, persist_lifecycle=False)
    assert m["lifecycle"]["persisted"] is False
    assert not (eng / "lifecycle").exists()
    m = build_report_model(eng)
    assert m["lifecycle"]["persisted"] is True and (eng / "lifecycle" / "triage.json").exists()


def test_discovery_os_domains_map_to_endpoint(tmp_path):
    # Integration pass: discovery emits windows/linux/macos/cloud; the counter matrix links endpoint.
    (tmp_path / "findings").mkdir()
    (tmp_path / "findings" / "telemetry-prereqs.json").write_text(json.dumps({"checks": [
        {"id": "D0-WIN-SYSMON", "domain": "windows", "status": "pass"},
        {"id": "D0-LINUX-AUDITD", "domain": "linux", "status": "fail"},
        {"id": "D0-AWS-CLOUDTRAIL-MULTIREGION", "domain": "cloud", "status": "pass"},
    ]}), encoding="utf-8")
    tel = air.load_telemetry_prereqs(tmp_path)
    assert set(tel["domains"]) == {"endpoint", "cloud"}
    assert tel["domains"]["endpoint"]["status"] == "fail"
    win = [c for c in tel["checks"] if c["id"] == "D0-WIN-SYSMON"][0]
    assert win["domain"] == "endpoint" and win["source_domain"] == "windows"


# ---------------------------------------------------------------- cross-lane review: report contracts
def _tel(tmp_path, doc):
    (tmp_path / "findings").mkdir(exist_ok=True)
    (tmp_path / "findings" / "telemetry-prereqs.json").write_text(json.dumps(doc), encoding="utf-8")
    return air.load_telemetry_prereqs(tmp_path)


def test_database_producer_labels_map_to_database_domain(tmp_path):
    tel = _tel(tmp_path, {"checks": [
        {"id": "S5-DB-1", "domain": "Databases & DSPM", "status": "fail"},
        {"id": "S5-DB-2", "domain": "4. Databases & DSPM", "status": "pass"},
        {"id": "X-AWS", "domain": "aws", "status": "pass"},
    ]})
    assert set(tel["domains"]) == {"database", "cloud"}
    assert tel["domains"]["database"]["status"] == "fail"


def test_dc_only_checks_on_member_server_do_not_keep_endpoint_partial(tmp_path):
    checks = [
        {"id": "D0-WIN-SYSMON", "domain": "windows", "status": "pass"},
        # explicit marker (current Invoke-ExpandedDiscovery) and legacy evidence-only form
        {"id": "D0-WIN-AUDIT-4662", "domain": "windows", "status": "not_assessed", "applicable": False,
         "evidence": "applies to domain controllers; this host is not a DC (review the Default Domain Controllers audit GPO)"},
        {"id": "D0-WIN-AUDIT-4769", "domain": "windows", "status": "not_assessed",
         "evidence": "applies to domain controllers; this host is not a DC (review the Default Domain Controllers audit GPO)"},
    ]
    tel = _tel(tmp_path, {"checks": checks})
    d = tel["domains"]["endpoint"]
    assert d["status"] == "pass" and d["not_applicable"] == 2 and d["not_assessed"] == 0
    st = {c["id"]: c["status"] for c in tel["checks"]}
    assert st["D0-WIN-AUDIT-4662"] == "not_applicable" and st["D0-WIN-AUDIT-4769"] == "not_applicable"
    # A genuinely unassessed check still keeps the domain partial; n/a alone is never a pass.
    checks.append({"id": "D0-WIN-SECLOG-SIZE", "domain": "windows", "status": "not_assessed", "evidence": "needs elevation"})
    assert _tel(tmp_path, {"checks": checks})["domains"]["endpoint"]["status"] == "partial"
    only_na = _tel(tmp_path, {"checks": checks[1:3]})
    assert only_na["domains"]["endpoint"]["status"] == "not_assessed"
    # applicable:false never downgrades a measured result.
    tel = _tel(tmp_path, {"checks": [{"id": "D0-WIN-AUDIT-4662", "domain": "windows", "status": "fail", "applicable": False}]})
    assert tel["domains"]["endpoint"]["status"] == "fail"


def test_telemetry_synthetic_is_filtered_per_check(tmp_path):
    doc = {"synthetic": True, "checks": [
        {"id": "D0-WIN-SYSMON", "domain": "windows", "status": "fail", "synthetic": False},
        {"id": "D0-AWS-CLOUDTRAIL-MULTIREGION", "domain": "cloud", "status": "pass", "synthetic": True},
    ]}
    tel = _tel(tmp_path, doc)
    assert tel["present"] is True and set(tel["domains"]) == {"endpoint"} and tel["synthetic_dropped"] == 1
    assert set(air.load_telemetry_prereqs(tmp_path, demo_mode=True)["domains"]) == {"endpoint", "cloud"}
    # Real file with a stamped demo check: the demo check is dropped, real checks kept.
    doc["synthetic"] = False
    assert set(_tel(tmp_path, doc)["domains"]) == {"endpoint"}
    # Legacy file (no per-check stamps) flagged synthetic is still dropped as a whole.
    tel = _tel(tmp_path, {"synthetic": True, "checks": [{"id": "A", "domain": "cloud", "status": "pass"}]})
    assert tel["present"] is False


def test_telemetry_demo_stamps_never_loosened_by_per_check_filter(tmp_path):
    # (a) per-check demo_mode with no "synthetic" key, unflagged file -> dropped (old read_contract gate).
    for stamp in ("demo_mode", "demoMode"):
        tel = _tel(tmp_path, {"checks": [{"id": "a", "domain": "cloud", "status": "pass", stamp: True}]})
        assert tel["domains"] == {} and tel["synthetic_dropped"] == 1
        tel = _tel(tmp_path, {"synthetic": False,
                              "checks": [{"id": "X", "domain": "windows", "status": "pass", stamp: True}]})
        assert tel["domains"] == {} and tel["synthetic_dropped"] == 1
    # (b) null per-check stamp inherits the synthetic file flag.
    tel = _tel(tmp_path, {"synthetic": True, "checks": [{"id": "a", "domain": "cloud", "status": "pass", "synthetic": None}]})
    assert tel["present"] is False and tel["synthetic_dropped"] == 1
    # (c) whole-file demo_mode overrides per-check synthetic:false.
    for stamp in ("demo_mode", "demoMode"):
        tel = _tel(tmp_path, {stamp: True, "checks": [{"id": "a", "domain": "cloud", "status": "pass", "synthetic": False}]})
        assert tel["domains"] == {} and tel["synthetic_dropped"] == 1
    # Demo rendering still shows them.
    assert "cloud" in air.load_telemetry_prereqs(tmp_path, demo_mode=True)["domains"]


def test_ai_config_items_already_reported_as_findings_are_not_double_counted(tmp_path):
    findings = _default_findings()
    findings["F-0009.md"] = ["id: F-0009", "title: Unpinned npx MCP server (1 occurrence(s))", "severity: High",
                             "workstream: ai", "counter_ids: C14", "check_id: aicfg-unpinned-npx-mcp-server",
                             "asset_key: aiconfig:unpinned npx mcp server"]
    eng = _eng(tmp_path, findings=findings)
    _put(eng, "findings/ai-config-scan.json", "ai-config-scan.json")
    air_m = build_report_model(eng)["ai_readiness"]
    c14 = {r["id"]: r for r in air_m["rows"]}["C14"]
    assert c14["open_count"] == 1 and c14["open"][0]["id"] == "F-0009"
    assert air_m["ai_config_scan"]["items"] == 1 and air_m["ai_config_scan"]["items_reported_as_findings"] == 1
    assert air._ai_config_issue_key("instruction-fetch-exec") == "instruction-fetch-exec"


def test_attacker_tempo_shown_and_org_tempo_not_measured(tmp_path):
    from axoltek.graph import tempo as gtempo
    eng = _eng(tmp_path)
    evs = [{"timestamp": f"2026-11-17T10:{ts}Z", "identity": "svc-web", "action": a,
            "outcome": "success", "control_plane": p}
           for ts, a, p in (("00:00", "listusers", "cloud"), ("00:05", "getcalleridentity", "identity"),
                            ("01:05", "createaccesskey", "cloud"))]
    res = gtempo.correlate_tempo(evs)
    assert res["summary"]["mttd_minutes"] is None and res["summary"]["mttc_minutes"] is None
    assert res["organisation_response"]["basis"] == "not_measured"
    gtempo.write_tempo(res, eng)
    m = build_report_model(eng)
    tp = m["ai_readiness"]["tempo"]
    assert tp["provenance"] == "not_assessed" and tp["mttd_minutes"] is None  # never invented
    assert tp["attacker_tempo"]["identities"] == 1
    assert tp["attacker_tempo"]["fastest_anomaly_to_privilege_minutes"] == 1.1
    html = render_html_report(m)
    assert "Attacker tempo measured in imported logs" in html and "not measured by these logs" in html
    md = render_markdown_report(m)
    assert "Attacker tempo measured in imported logs" in md
    # A measured org MTTD/MTTC (benign exercise) still wins and suppresses the "not measured" note.
    _put(eng, "findings/tempo.json", "tempo.json")
    tp = build_report_model(eng)["ai_readiness"]["tempo"]
    assert tp["provenance"] == "measured" and tp["attacker_tempo"] is None

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CM-1 tests: intel freshness API, KEV delta detector, KEV-delta rescan trigger. Offline only."""

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.drift.scheduler import generate_kev_delta_rescan_trigger
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.freshness import (
    FRESH,
    MISSING,
    NOT_CURRENT,
    STALE,
    cache_freshness,
    classify_age,
    feed_freshness,
    parse_iso,
    record_fetch,
)
from axoltek.intel.kev_delta import (
    compute_kev_delta,
    delta_from_cache,
    previous_snapshot_path,
    snapshot_before_update,
)
from axoltek.intel.manager import IntelCacheManager

FIX = Path(__file__).parent / "fixtures" / "intel"
NOW = datetime(2026, 11, 18, 12, 0, 0, tzinfo=timezone.utc)


def _cache(tmp_path: Path, generated_at: str = "2026-11-18T06:00:00Z") -> Path:
    c = tmp_path / "cache"
    c.mkdir()
    (c / "manifest.json").write_text(json.dumps({
        "schema": "axoltek.intel-cache/1", "generated_at": generated_at,
        "sources": {"cisa_kev": {"file": "cisa_kev.json"}, "tor_exit": {"file": "tor_exit_nodes.txt"}},
    }), encoding="utf-8")
    shutil.copy(FIX / "kev_current.json", c / "cisa_kev.json")
    (c / "tor_exit_nodes.txt").write_text("198.51.100.1\n", encoding="utf-8")
    return c


# ----------------------------------------------------------------------------- freshness

@pytest.mark.parametrize("hours,expected", [
    (0, FRESH), (24, FRESH), (25, STALE), (24 * 7, STALE), (24 * 7 + 1, NOT_CURRENT), (24 * 400, NOT_CURRENT),
])
def test_classify_age_thresholds(hours, expected):
    assert classify_age(timedelta(hours=hours)) == expected


def test_parse_iso_variants():
    assert parse_iso("2026-11-01") == datetime(2026, 11, 1, tzinfo=timezone.utc)
    assert parse_iso("2026-11-01T05:00:00Z").hour == 5
    assert parse_iso("2026-11-01T05:00:00+13:00").hour == 16  # previous day UTC
    assert parse_iso("garbage") is None
    assert parse_iso(None) is None


def test_feed_basis_priority(tmp_path):
    c = _cache(tmp_path)
    manifest = json.loads((c / "manifest.json").read_text())
    # KEV has an embedded dateReleased (2026-11-17) which beats manifest.generated_at
    rec = feed_freshness("cisa_kev", c / "cisa_kev.json", manifest, NOW)
    assert rec["basis"] == "feed.embedded"
    assert rec["status"] == STALE and rec["age_hours"] == 36.0
    # Tor list (text) falls back to manifest.generated_at
    rec = feed_freshness("tor_exit", c / "tor_exit_nodes.txt", manifest, NOW)
    assert rec["basis"] == "manifest.generated_at" and rec["status"] == FRESH
    # manifest fetched_at wins over everything
    record_fetch(c, "cisa_kev", "cisa_kev.json", now=NOW - timedelta(hours=1))
    manifest = json.loads((c / "manifest.json").read_text())
    rec = feed_freshness("cisa_kev", c / "cisa_kev.json", manifest, NOW)
    assert rec["basis"] == "manifest.fetched_at" and rec["status"] == FRESH


def test_record_fetch_is_additive(tmp_path):
    c = _cache(tmp_path)
    record_fetch(c, "cisa_kev", "cisa_kev.json", now=NOW, count=4)
    m = json.loads((c / "manifest.json").read_text())
    assert m["schema"] == "axoltek.intel-cache/1"
    assert m["sources"]["cisa_kev"]["file"] == "cisa_kev.json"
    assert m["sources"]["cisa_kev"]["fetched_at"] == "2026-11-18T12:00:00Z"
    assert m["sources"]["cisa_kev"]["count"] == 4
    assert "tor_exit" in m["sources"]


def test_cache_freshness_overall_and_warnings(tmp_path):
    c = _cache(tmp_path)
    f = cache_freshness(c, now=NOW)
    feeds = {r["feed"]: r for r in f["feeds"]}
    assert feeds["epss"]["status"] == MISSING and feeds["epss"]["present"] is False
    assert f["overall"] == STALE
    assert f["can_claim_current"] is True
    assert any("cisa_kev" in w for w in f["warnings"])
    # Eight days later nothing may be described as current, but it is a warning, not an error.
    f2 = cache_freshness(c, now=NOW + timedelta(days=8))
    assert f2["overall"] == NOT_CURRENT and f2["can_claim_current"] is False
    assert any("must not be described as current" in w for w in f2["warnings"])


def test_cache_freshness_empty_and_missing_dir(tmp_path):
    f = cache_freshness(tmp_path / "nope", now=NOW)
    assert f["overall"] == MISSING and f["can_claim_current"] is False


def test_future_dated_feed_is_not_negative(tmp_path):
    c = _cache(tmp_path, generated_at="2027-01-01T00:00:00Z")
    rec = feed_freshness("tor_exit", c / "tor_exit_nodes.txt",
                         json.loads((c / "manifest.json").read_text()), NOW)
    assert rec["age_hours"] == 0.0 and rec["status"] == FRESH


def test_manager_freshness_api(tmp_path):
    c = _cache(tmp_path)
    m = IntelCacheManager(cache_dir=c)
    fr = m.get_freshness(now=NOW)
    assert fr["overall"] == STALE
    assert m.can_claim_current(now=NOW) is True
    assert m.can_claim_current(now=NOW + timedelta(days=30)) is False
    status = m.get_status()
    # Existing keys are preserved; freshness is additive.
    assert {"cache_dir", "is_loaded", "counts", "attribution", "freshness"} <= set(status)
    advis = [r for r in fr["feeds"] if r["feed"] == "advisories"]
    assert advis and advis[0]["status"] == MISSING


def test_shipped_cache_is_not_current_after_a_week():
    # The shipped cache is dated 2026-11-01: on 2026-11-18 it must not be claimed as current.
    m = IntelCacheManager()
    assert m.get_freshness(now=NOW)["can_claim_current"] is False


# ----------------------------------------------------------------------------- KEV delta

def test_kev_delta_lists_added_and_removed():
    d = compute_kev_delta(FIX / "kev_previous.json", FIX / "kev_current.json")
    assert d.baseline_present
    assert d.added_cves == ["CVE-2024-6387", "CVE-2021-41773", "CVE-2026-99999"]  # by dateAdded
    assert d.removed == ["CVE-2019-0001"]
    assert d.previous_version == "2026.11.10" and d.current_version == "2026.11.17"
    assert d.has_changes
    js = d.to_dict()
    assert js["added"][0]["cve_id"] == "CVE-2024-6387"


def test_kev_delta_accepts_catalog_and_dict():
    prev = json.loads((FIX / "kev_previous.json").read_text())
    cur = CisaKevCatalog.from_file(FIX / "kev_current.json")
    d = compute_kev_delta(prev, cur)
    assert set(d.added_cves) == {"CVE-2021-41773", "CVE-2024-6387", "CVE-2026-99999"}


def test_kev_delta_first_run_has_no_additions(tmp_path):
    d = compute_kev_delta(tmp_path / "missing.json", FIX / "kev_current.json")
    assert d.baseline_present is False and d.added == [] and not d.has_changes
    d2 = compute_kev_delta(None, FIX / "kev_current.json")
    assert d2.added == []


def test_snapshot_and_delta_from_cache(tmp_path):
    c = tmp_path / "cache"
    c.mkdir()
    assert snapshot_before_update(c) is None  # nothing to snapshot yet
    shutil.copy(FIX / "kev_previous.json", c / "cisa_kev.json")
    snap = snapshot_before_update(c)
    assert snap == previous_snapshot_path(c) and snap.exists()
    shutil.copy(FIX / "kev_current.json", c / "cisa_kev.json")  # simulated update
    d = delta_from_cache(c)
    assert "CVE-2021-41773" in d.added_cves
    m = IntelCacheManager(cache_dir=c)
    assert m.kev_delta().added_cves == d.added_cves


# ----------------------------------------------------------------------------- trigger

RUN_AT = datetime(2026, 11, 18, 14, 30, tzinfo=timezone.utc)


def test_trigger_not_fired_without_delta_or_intersection():
    t = generate_kev_delta_rescan_trigger([], ["10.0.0.1"], run_at=RUN_AT)
    assert t["triggered"] is False and t["reason"] == "no KEV delta" and t["definitions"] == {}
    t = generate_kev_delta_rescan_trigger(["CVE-2026-99999"], [], run_at=RUN_AT)
    assert t["triggered"] is False and "does not intersect" in t["reason"]


def test_trigger_excludes_never_auto_touch_assets():
    t = generate_kev_delta_rescan_trigger(["CVE-2024-6387"], ["10.0.0.5"], run_at=RUN_AT,
                                          never_auto_touch_assets=["10.0.0.5"])
    assert t["triggered"] is False and "never-auto-touch" in t["reason"]
    assert t["excluded_assets"] == ["10.0.0.5"]


def test_trigger_generates_all_scheduler_definitions():
    t = generate_kev_delta_rescan_trigger(
        ["cve-2021-41773", "CVE-2024-6387"], ["203.0.113.10", "10.0.0.30", "10.0.0.5"],
        never_auto_touch_assets=["10.0.0.5"], run_at=RUN_AT,
        engagement_dir="C:\\Eng Dir", scope_path="C:\\Eng Dir\\scope.json")
    assert t["triggered"] is True
    assert t["cves"] == ["CVE-2021-41773", "CVE-2024-6387"]
    assert t["rescan_assets"] == ["10.0.0.30", "203.0.113.10"]
    assert t["excluded_assets"] == ["10.0.0.5"]
    assert t["run_at"] == "2026-11-18T14:30:00Z"
    argv = t["command"]["windows"]
    assert "-Delta" in argv and "-Execute" in argv and "-ScanProfile" in argv
    assert argv[argv.index("-ScanProfile") + 1] == "Quick"
    d = t["definitions"]
    assert set(d) == {"task_scheduler_xml", "systemd_timer", "systemd_service", "crontab", "launchd_plist"}
    assert "<TimeTrigger>" in d["task_scheduler_xml"] and "2026-11-18T14:30:00Z" in d["task_scheduler_xml"]
    assert "<RunLevel>LeastPrivilege</RunLevel>" in d["task_scheduler_xml"]
    assert "-Delta" in d["task_scheduler_xml"] and "&quot;C:\\Eng Dir&quot;" in d["task_scheduler_xml"]
    assert "OnCalendar=2026-11-18 14:30:00 UTC" in d["systemd_timer"]
    assert "NoNewPrivileges=true" in d["systemd_service"] and "'C:\\Eng Dir'" in d["systemd_service"]
    assert d["crontab"].splitlines()[1].startswith("30 14 18 11 * /usr/bin/pwsh")
    assert "<integer>11</integer>" in d["launchd_plist"] and "<string>-Delta</string>" in d["launchd_plist"]


def test_trigger_xml_escapes_and_is_well_formed():
    import xml.etree.ElementTree as ET
    t = generate_kev_delta_rescan_trigger(["CVE-2021-41773"], ["h1"], run_at=RUN_AT,
                                          script_path='C:\\x\\a&b<c>.ps1')
    xml = t["definitions"]["task_scheduler_xml"].replace('encoding="UTF-16"', 'encoding="UTF-8"')
    root = ET.fromstring(xml.encode("utf-8"))
    assert root is not None
    plist = t["definitions"]["launchd_plist"].split("\n", 2)[2]  # drop XML decl + DOCTYPE
    ET.fromstring(plist.encode("utf-8"))


def test_trigger_rejects_unknown_profile():
    with pytest.raises(ValueError):
        generate_kev_delta_rescan_trigger(["CVE-2021-41773"], ["h1"], run_at=RUN_AT, scan_profile="Evil")


def test_existing_scheduler_generators_unchanged():
    from axoltek.drift.scheduler import generate_crontab, generate_task_scheduler_xml
    assert generate_crontab("daily").startswith("0 2 * * *")
    assert "-NonInteractive -ScanProfile Standard" in generate_task_scheduler_xml()


# ----------------------------------------------------------------------------- runtime vuln-content feeds

def test_runtime_vuln_feeds_registered_in_defaults():
    from axoltek.intel.freshness import DEFAULT_FEED_FILES
    assert DEFAULT_FEED_FILES["msrc"] == "msrc/index.json"
    assert DEFAULT_FEED_FILES["osv"] == "osv/manifest.json"
    assert DEFAULT_FEED_FILES["endoflife"] == "eol/index.json"


def test_missing_vuln_feeds_do_not_block_can_claim_current(tmp_path):
    c = _cache(tmp_path)
    f = cache_freshness(c, now=NOW)
    feeds = {r["feed"]: r for r in f["feeds"]}
    for fid in ("msrc", "osv", "endoflife"):
        assert feeds[fid]["status"] == MISSING and feeds[fid]["present"] is False
    assert f["can_claim_current"] is True and f["overall"] == STALE
    assert not any(fid in w for w in f["warnings"] for fid in ("msrc", "osv", "endoflife"))


def test_present_vuln_feed_counts_and_old_one_removes_current(tmp_path):
    c = _cache(tmp_path)
    (c / "eol").mkdir()
    (c / "eol" / "index.json").write_text(json.dumps({"schema": "axoltek.eol-index/1", "products": {}}),
                                          encoding="utf-8")
    record_fetch(c, "endoflife", "eol/index.json", now=NOW - timedelta(hours=2), records=0)
    f = cache_freshness(c, now=NOW)
    rec = {r["feed"]: r for r in f["feeds"]}["endoflife"]
    assert rec["present"] and rec["status"] == FRESH and rec["basis"] == "manifest.fetched_at"
    assert f["can_claim_current"] is True
    # The same feed ten days old: nothing may be called current any more.
    record_fetch(c, "endoflife", "eol/index.json", now=NOW - timedelta(days=10))
    f = cache_freshness(c, now=NOW)
    assert f["can_claim_current"] is False
    assert any("endoflife" in w for w in f["warnings"])


def test_shipped_manifest_lists_vuln_feeds_without_breaking_freshness():
    shipped = Path(__file__).resolve().parents[3] / "data" / "intel-cache"
    f = cache_freshness(shipped, now=NOW)
    feeds = {r["feed"]: r for r in f["feeds"]}
    for fid in ("msrc", "osv", "endoflife"):
        assert fid in feeds


# ----------------------------------------------------------------------------- record_fetch safety (unit B2)

def test_record_fetch_refuses_to_replace_corrupt_manifest(tmp_path):
    """A truncated manifest (crash mid-write) must never be replaced by an empty one, which would
    silently drop every licence/attribution entry."""
    c = tmp_path / "cache"
    c.mkdir()
    truncated = '{"schema": "axoltek.intel-cache/1", "sources": {"cisa_kev": {"license": "x"'
    (c / "manifest.json").write_text(truncated, encoding="utf-8")
    with pytest.raises(ValueError, match="not overwritten"):
        record_fetch(c, "cisa_kev", "cisa_kev.json", now=NOW)
    assert (c / "manifest.json").read_text(encoding="utf-8") == truncated
    (c / "manifest.json").write_text("[1, 2]", encoding="utf-8")  # valid JSON, wrong shape
    with pytest.raises(ValueError):
        record_fetch(c, "cisa_kev", "cisa_kev.json", now=NOW)
    assert (c / "manifest.json").read_text(encoding="utf-8") == "[1, 2]"


def test_record_fetch_maps_sha256_to_snapshot_sha256(tmp_path):
    c = _cache(tmp_path)
    record_fetch(c, "cisa_kev", "cisa_kev.json", now=NOW, sha256="ef" * 32, records=7,
                 source_url="https://example.invalid/feed")
    src = json.loads((c / "manifest.json").read_text())["sources"]["cisa_kev"]
    assert src["snapshot_sha256"] == "ef" * 32 and "sha256" not in src
    assert src["records"] == 7 and src["source_url"] == "https://example.invalid/feed"


def test_record_fetch_allow_new_false_and_atomic_write(tmp_path):
    c = _cache(tmp_path)
    before = (c / "manifest.json").read_text()
    with pytest.raises(ValueError, match="not registered"):
        record_fetch(c, "eol", "eol/index.json", now=NOW, allow_new=False)
    assert (c / "manifest.json").read_text() == before
    record_fetch(c, "tor_exit", "tor_exit_nodes.txt", now=NOW, allow_new=False)
    assert json.loads((c / "manifest.json").read_text())["sources"]["tor_exit"]["fetched_at"]
    assert not list(c.glob("*.tmp")) and sorted(p.name for p in c.iterdir()) == [
        "cisa_kev.json", "manifest.json", "tor_exit_nodes.txt"]
    # a missing manifest is still created (first run of an updater on an empty cache dir)
    fresh = tmp_path / "fresh"
    record_fetch(fresh, "cisa_kev", "cisa_kev.json", now=NOW)
    assert json.loads((fresh / "manifest.json").read_text())["sources"]["cisa_kev"]["fetched_at"]

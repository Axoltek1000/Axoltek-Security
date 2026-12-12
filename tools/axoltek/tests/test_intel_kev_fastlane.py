# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""R-2 engine + S-7 version-check spec tests (KEV x inventory -> SLA items). Offline only."""

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.drift.scheduler import generate_kev_delta_rescan_trigger
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.cpe_match import NvdIndex
from axoltek.intel.inventory_products import (
    host_products,
    inventory_products,
    is_internet_facing,
    is_never_auto_touch,
    normalise_vendor_product,
)
from axoltek.intel.kev_delta import compute_kev_delta
from axoltek.intel.kev_fastlane import (
    DEFAULT_SLA_HOURS,
    POC_UNVERIFIED,
    compute_emergency_items,
    evaluate_version,
    generate_version_check_specs,
    load_findings,
    load_sla_config,
    run_fastlane,
    sla_hours_for,
)

FIX = Path(__file__).parent / "fixtures" / "intel"
NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)


def _kev():
    return CisaKevCatalog.from_file(FIX / "kev_current.json")


def _nvd():
    return NvdIndex.from_dir(FIX / "nvd")


def _inv():
    return json.loads((FIX / "inventory.json").read_text())["hosts"]


def _by(items):
    return {(i["cve"], i["asset"]): i for i in items}


def _engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "engagement"
    (eng / "assets").mkdir(parents=True)
    shutil.copy(FIX / "inventory.json", eng / "assets" / "inventory.json")
    cache = tmp_path / "cache"
    cache.mkdir()
    shutil.copy(FIX / "kev_current.json", cache / "cisa_kev.json")
    shutil.copytree(FIX / "nvd", cache / "nvd")
    return eng


# ----------------------------------------------------------------------------- inventory helpers

def test_inventory_flags():
    assert is_internet_facing({"ip": "203.0.113.10"}) is False  # TEST-NET is not global
    assert is_internet_facing({"ip": "8.8.8.8"}) is True
    assert is_internet_facing({"ip": "10.0.0.1", "exposure": "internet"}) is True
    assert is_internet_facing({"ip": "8.8.8.8", "internet_facing": False}) is False
    assert is_never_auto_touch({"hostname": "dc01"}) is True
    assert is_never_auto_touch({"class": "domain controller"}) is True
    assert is_never_auto_touch({"notes": "Veeam backup server"}) is True
    assert is_never_auto_touch({"roles": ["hypervisor"]}) is True
    assert is_never_auto_touch({"hostname": "graphics-01", "notes": "Not exposed"}) is False


def test_host_products_and_normalisation():
    prods = host_products({"services": ["80/http (Apache httpd 2.4.49)", "22/ssh (OpenSSH 8.9p1 Ubuntu)",
                                        "9100/jetdirect"],
                           "software": [{"vendor": "Progress", "name": "MOVEit Transfer", "version": "2023.0.1"}]})
    keys = {(p["vendor"], p["product"], p["version"]) for p in prods}
    assert ("apache", "http_server", "2.4.49") in keys
    assert ("openbsd", "openssh", "8.9") in keys
    assert ("progress", "moveit_transfer", "2023.0.1") in keys
    assert normalise_vendor_product("Apache", "HTTP Server") == ("apache", "http_server")
    assert normalise_vendor_product("Apache", "Log4j") == ("apache", "log4j")  # never httpd
    assert normalise_vendor_product("OpenBSD", "OpenSSH") == ("openbsd", "openssh")


# ----------------------------------------------------------------------------- SLA

def test_sla_rules():
    kev = _kev()
    cfg = dict(DEFAULT_SLA_HOURS)
    assert sla_hours_for(kev.get("CVE-2021-41773"), True, cfg) == (48, "internet_facing")
    assert sla_hours_for(kev.get("CVE-2021-41773"), False, cfg) == (168, "internal")
    assert sla_hours_for(kev.get("CVE-2024-6387"), False, cfg) == (24, "kev_known_ransomware_use")
    assert sla_hours_for(kev.get("CVE-2024-6387"), True, cfg) == (24, "kev_known_ransomware_use")


def test_sla_config_overrides(tmp_path):
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "kev-sla.json").write_text(json.dumps(
        {"internet_facing_hours": 12, "internal_hours": "bad", "ransomware_hours": 0}), encoding="utf-8")
    cfg = load_sla_config(tmp_path)
    assert cfg["internet_facing_hours"] == 12
    assert cfg["internal_hours"] == 168 and cfg["ransomware_hours"] == 24  # invalid values ignored
    assert load_sla_config(tmp_path, {"internal_hours": 72})["internal_hours"] == 72


# ----------------------------------------------------------------------------- engine

def test_emergency_items_version_aware():
    items = compute_emergency_items(_kev(), _inv(), [], _nvd(), now=NOW)
    by = _by(items)
    # Apache 2.4.49 is in the vulnerable range; 2.4.57 is outside it and must not appear
    apache = by[("CVE-2021-41773", "203.0.113.10")]
    assert apache["match_basis"] == "version_in_vulnerable_range"
    assert ("CVE-2021-41773", "10.0.0.20") not in by
    assert apache["sla_hours"] == 168  # TEST-NET address is not globally routable -> internal
    assert apache["due_by"] == "2026-11-25T12:00:00Z"
    assert apache["state"] == "open" and apache["ticket_ref"] is None
    # OpenSSH: ransomware-associated KEV -> 24 h; the DC is flagged never-auto-touch
    assert by[("CVE-2024-6387", "10.0.0.30")]["sla_hours"] == 24
    assert by[("CVE-2024-6387", "10.0.0.5")]["never_auto_touch"] is True
    # KEV entry with no inventory presence produces nothing
    assert not any(i["cve"] == "CVE-2026-99999" for i in items)
    # Log4j is not mis-matched to Apache httpd hosts
    assert not any(i["cve"] == "CVE-2021-44228" for i in items)
    for i in items:
        assert set(i) >= {"cve", "asset", "product", "kev_date_added", "sla_hours", "due_by", "state", "ticket_ref"}
        assert i["state"] in ("open", "patched", "verified", "hunted")


def test_internet_facing_shortens_sla():
    inv = _inv()
    inv[0]["exposure"] = "internet"
    by = _by(compute_emergency_items(_kev(), inv, [], _nvd(), now=NOW))
    assert by[("CVE-2021-41773", "203.0.113.10")]["sla_hours"] == 48
    assert by[("CVE-2021-41773", "203.0.113.10")]["sla_reason"] == "internet_facing"


def test_product_match_without_nvd_is_labelled_unconfirmed():
    by = _by(compute_emergency_items(_kev(), _inv(), [], None, now=NOW))
    assert by[("CVE-2021-41773", "10.0.0.20")]["match_basis"] == "product_match_version_unconfirmed"


def test_delta_restriction():
    delta = compute_kev_delta(FIX / "kev_previous.json", FIX / "kev_current.json")
    items = compute_emergency_items(_kev(), _inv(), [], _nvd(), only_cves=delta.added_cves, now=NOW)
    assert {i["cve"] for i in items} == {"CVE-2021-41773", "CVE-2024-6387"}
    none = compute_emergency_items(_kev(), _inv(), [], _nvd(), only_cves=[], now=NOW)
    assert none == []


def test_findings_cve_path_and_poc_is_informational():
    findings = [{"cve": "CVE-2021-41773", "asset_key": "10.0.0.99:CVE-2021-41773", "product": "apache http server",
                 "poc_available": "true"}]
    base = [{"cve": "CVE-2021-41773", "asset_key": "10.0.0.99:CVE-2021-41773", "product": "apache http server"}]
    with_poc = _by(compute_emergency_items(_kev(), _inv(), findings, _nvd(), now=NOW))
    without = _by(compute_emergency_items(_kev(), _inv(), base, _nvd(), now=NOW))
    a, b = with_poc[("CVE-2021-41773", "10.0.0.99")], without[("CVE-2021-41773", "10.0.0.99")]
    assert a["match_basis"] == "finding_cve"
    assert a["poc_provenance"] == POC_UNVERIFIED and b["poc_provenance"] is None
    # A public PoC never changes priority, SLA or due date
    for k in ("sla_hours", "due_by", "sla_reason", "state"):
        assert a[k] == b[k]


def test_clock_state_and_ticket_survive_reruns():
    first = compute_emergency_items(_kev(), _inv(), [], _nvd(), now=NOW)
    prev = {"items": first}
    key = ("CVE-2024-6387", "10.0.0.30")
    for it in prev["items"]:
        if (it["cve"], it["asset"]) == key:
            it["state"] = "patched"
            it["ticket_ref"] = "CHG-1234"
    later = NOW + timedelta(hours=30)
    second = _by(compute_emergency_items(_kev(), _inv(), [], _nvd(), previous=prev, now=later))
    it = second[key]
    assert it["detected_at"] == "2026-11-18T12:00:00Z" and it["due_by"] == "2026-11-19T12:00:00Z"
    assert it["state"] == "patched" and it["ticket_ref"] == "CHG-1234"
    assert it["overdue"] is False  # not open
    dc = second[("CVE-2024-6387", "10.0.0.5")]
    assert dc["overdue"] is True and dc["last_seen"] == "2026-11-19T18:00:00Z"


def test_items_not_redetected_are_kept_not_dropped():
    first = compute_emergency_items(_kev(), _inv(), [], _nvd(), now=NOW)
    inv = _inv()
    inv[2]["services"] = ["22/ssh (OpenSSH 9.9)"]  # upgraded beyond the vulnerable range
    second = _by(compute_emergency_items(_kev(), inv, [], _nvd(), previous={"items": first}, now=NOW))
    kept = second[("CVE-2024-6387", "10.0.0.30")]
    assert kept["still_detected"] is False and kept["state"] == "open"


# ----------------------------------------------------------------------------- S-7 specs

def test_version_check_specs():
    items = compute_emergency_items(_kev(), _inv(), [], _nvd(), now=NOW)
    specs = {s["cve"]: s for s in generate_version_check_specs(items, _kev(), _nvd())}
    ssh = specs["CVE-2024-6387"]
    assert ssh["cpe"] == "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    assert ssh["vulnerable_ranges"] == [{"versionStartIncluding": "8.5", "versionEndExcluding": "9.8"}]
    assert ssh["fixed_versions"] == ["9.8"]
    assert ssh["assets"] == ["10.0.0.30", "10.0.0.5"]
    assert ssh["method"] == "version_detection_only" and ssh["tier"] == 1
    assert evaluate_version(ssh, "9.7") == "vulnerable"
    assert evaluate_version(ssh, "9.8") == "not_vulnerable"
    assert evaluate_version(ssh, "") == "unknown"
    blob = json.dumps(specs).lower()
    for bad in ("http://", "payload\":", "msfvenom", "curl "):
        assert bad not in blob


def test_specs_without_ranges_say_so():
    items = compute_emergency_items(_kev(), _inv(), [], None, now=NOW)
    specs = generate_version_check_specs(items, _kev(), None)
    assert specs and all(s["vulnerable_ranges"] == [] for s in specs)
    assert evaluate_version(specs[0], "1.0") == "unknown"
    assert specs[0]["ranges_source"].startswith("unavailable")


# ----------------------------------------------------------------------------- contract writers

def test_run_fastlane_writes_contracts(tmp_path):
    eng = _engagement(tmp_path)
    (eng / "findings").mkdir()
    (eng / "findings" / "f-vuln-01.md").write_text(
        "id: F-VULN-01\ncve: CVE-2021-41773\nasset_key: 10.0.0.77:CVE-2021-41773\nassets: 10.0.0.77 (apache)\n",
        encoding="utf-8")
    res = run_fastlane(eng, cache_dir=tmp_path / "cache", now=NOW)
    data = json.loads((eng / "intel" / "kev-emergency.json").read_text(encoding="utf-8"))
    assert data["items"] and data["scope"] == "full_kev"
    assert any(i["asset"] == "10.0.0.77" and i["match_basis"] == "finding_cve" for i in data["items"])
    checks = json.loads((eng / "intel" / "kev-version-checks.json").read_text(encoding="utf-8"))
    assert checks["specs"]
    # Re-run later: clock preserved from the file on disk
    run_fastlane(eng, cache_dir=tmp_path / "cache", now=NOW + timedelta(days=1))
    again = json.loads((eng / "intel" / "kev-emergency.json").read_text(encoding="utf-8"))
    assert {i["detected_at"] for i in again["items"]} == {"2026-11-18T12:00:00Z"}
    assert res["emergency"]["sla_config"] == DEFAULT_SLA_HOURS


def test_load_findings_parses_only_cve_findings(tmp_path):
    (tmp_path / "findings").mkdir()
    (tmp_path / "findings" / "a.md").write_text("id: A\ncve: CVE-2024-6387\n", encoding="utf-8")
    (tmp_path / "findings" / "b.md").write_text("id: B\ntitle: no cve\n", encoding="utf-8")
    fs = load_findings(tmp_path)
    assert [f["id"] for f in fs] == ["A"]
    assert load_findings(tmp_path / "missing") == []


def test_empty_engagement_never_crashes(tmp_path):
    eng = tmp_path / "e"
    eng.mkdir()
    res = run_fastlane(eng, cache_dir=tmp_path / "nocache", now=NOW, write=False)
    assert res["emergency"]["items"] == [] and res["version_checks"]["specs"] == []


def test_end_to_end_delta_to_trigger():
    """KEV delta -> emergency items -> rescan trigger (never-auto-touch excluded)."""
    delta = compute_kev_delta(FIX / "kev_previous.json", FIX / "kev_current.json")
    items = compute_emergency_items(_kev(), _inv(), [], _nvd(), only_cves=delta.added_cves, now=NOW)
    nat = [i["asset"] for i in items if i["never_auto_touch"]]
    trig = generate_kev_delta_rescan_trigger(delta.added_cves, [i["asset"] for i in items],
                                             never_auto_touch_assets=nat, run_at=NOW)
    assert trig["triggered"] is True
    assert "10.0.0.5" in trig["excluded_assets"] and "10.0.0.5" not in trig["rescan_assets"]
    assert set(trig["rescan_assets"]) == {"203.0.113.10", "10.0.0.30"}


def test_delta_only_run_does_not_mark_out_of_scope_items_undetected():
    """A --delta-only run after a full run must carry other CVEs' items over unchanged."""
    full = compute_emergency_items(_kev(), _inv(), [], _nvd(), now=NOW)
    out_of_scope = [i for i in full if i["cve"] != "CVE-2021-41773"]
    assert out_of_scope
    delta = _by(compute_emergency_items(_kev(), _inv(), [], _nvd(), only_cves=["CVE-2021-41773"],
                                        previous={"items": full}, now=NOW + timedelta(hours=1)))
    for it in out_of_scope:
        carried = delta[(it["cve"], it["asset"])]
        assert carried["still_detected"] is True and carried["overdue"] == it["overdue"]


def test_trigger_windows_quoting_handles_trailing_backslash():
    trig = generate_kev_delta_rescan_trigger(["CVE-2024-6387"], ["10.0.0.30"],
                                             engagement_dir="C:\\Eng Dir\\", run_at=NOW)
    xml = trig["definitions"]["task_scheduler_xml"]
    assert "&quot;C:\\Eng Dir\\\\&quot;" in xml
    assert "advisory" in trig["note"]

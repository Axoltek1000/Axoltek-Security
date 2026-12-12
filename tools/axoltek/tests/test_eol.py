# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/eol: endoflife.date sync, release-cycle derivation, status/severity and F-EOL findings.

Offline only: downloads go through an injected fake opener and all lifecycle data is SYNTHETIC
(tools/axoltek/tests/fixtures/vulncontent/eol/). The evaluation day is fixed at 2026-11-28.
"""
import datetime as dt
import io
import json
import shutil
from pathlib import Path

import pytest

from axoltek.intel import eol
from axoltek.intel import feed_fetch

FIX = Path(__file__).resolve().parent / "fixtures" / "vulncontent" / "eol"
TODAY = dt.date(2026, 11, 28)
RUN_ID = "20261128T040000Z-0a1b2c"


@pytest.fixture()
def emap():
    return eol.load_eol_map()


@pytest.fixture()
def index():
    return json.loads((FIX / "index.json").read_text(encoding="utf-8"))


@pytest.fixture()
def cache(tmp_path):
    c = tmp_path / "cache"
    (c / "eol").mkdir(parents=True)
    shutil.copy(FIX / "index.json", c / "eol" / "index.json")
    return c


@pytest.fixture()
def eng(tmp_path):
    e = tmp_path / "eng"
    (e / "assets").mkdir(parents=True)
    shutil.copy(FIX / "software-inventory.json", e / "assets" / "software-inventory.json")
    shutil.copy(FIX / "inventory.json", e / "assets" / "inventory.json")
    return e


def _host(ip="10.0.0.1", **os_info):
    return {"ip": ip, "collector": "winrm", "reach_status": "ok", "os": os_info, "packages": []}


def _win_client(build, edition, display=None, family=None):
    return _host(family="windows", id="windows", version_id=f"10.0.{build}",
                 win={"current_build": build, "edition_id": edition, "display_version": display,
                      "product_family": family, "installation_type": "Client"})


# ----------------------------------------------------------------------------- shipped map

def test_eol_map_is_valid_and_complete(emap):
    slugs = emap["sync_slugs"]
    assert len(slugs) == len(set(slugs))
    for needed in ("windows", "windows-server", "ubuntu", "debian", "rhel", "almalinux", "rocky-linux",
                   "alpine-linux", "sles", "centos", "openssl", "php", "nginx", "apache-http-server",
                   "postgresql", "mysql", "nodejs", "python", "dotnet", "eclipse-temurin", "oracle-jdk",
                   "mssqlserver", "msexchange"):
        assert needed in slugs
    # every mapped slug is downloaded, every rule is implemented, every regex compiles
    import re
    for rule in emap["os"]:
        assert rule["slug"] in slugs
        assert rule["rule"] in ("windows_client", "windows_server") or rule["rule"] in eol._SIMPLE_RULES
    for app in emap["apps"]:
        assert app["slug"] in slugs
        assert app["rule"] == "latest_bucket" or app["rule"] in eol._SIMPLE_RULES
        if app["rule"] == "latest_bucket":
            assert app["slug"] == "mssqlserver"
        for pat in app["windows"]:
            re.compile(pat["display_name_re"])
            if pat.get("publisher_re"):
                re.compile(pat["publisher_re"])
    assert emap["apps_on_distro_packages"] is False


# ----------------------------------------------------------------------------- normalising

def test_normalise_v1_product():
    doc = json.loads((FIX / "v1-product-windows.json").read_text(encoding="utf-8"))
    rels = {r["cycle"]: r for r in eol.normalise_releases(doc)}
    assert "bad cycle with spaces" not in rels
    assert rels["11-23h2-e"] == {"cycle": "11-23h2-e", "eol": "2026-11-10", "support": "2026-11-10",
                                 "extendedSupport": None, "lts": False, "latest": "10.0.22631",
                                 "releaseDate": "2023-10-31"}
    assert rels["10-22h2"]["extendedSupport"] == "2028-10-10"
    assert rels["10-21h2-e-lts"]["lts"] is True
    assert rels["10-1507"]["eol"] is True and rels["10-1507"]["latest"] is None


def test_normalise_legacy_list():
    doc = json.loads((FIX / "legacy-example-linux.json").read_text(encoding="utf-8"))
    rels = {r["cycle"]: r for r in eol.normalise_releases(doc)}
    assert set(rels) == {"24.04", "20.04", "13"}
    assert rels["24.04"]["extendedSupport"] == "2034-04-25" and rels["24.04"]["lts"] is True
    assert rels["13"]["eol"] is False


def test_normalise_rejects_garbage():
    assert eol.normalise_releases("x") == []
    assert eol.normalise_releases({"result": {"releases": "nope"}}) == []
    assert eol.normalise_releases([{"cycle": "1", "eol": {"a": 1}}])[0]["eol"] is None


# ----------------------------------------------------------------------------- cycle derivation

@pytest.mark.parametrize("build,edition,expected", [
    (22631, "Enterprise", "11-23h2-e"),
    (22631, "Education", "11-23h2-e"),
    (22631, "Professional", "11-23h2-w"),
    (22631, "Core", "11-23h2-w"),
    (19045, "Enterprise", "10-22h2"),          # no edition split for 22H2: falls back
    (19044, "EnterpriseS", "10-21h2-e-lts"),   # LTSC never maps to the GA cycle
    (26100, "Professional", "11-24h2-w"),
])
def test_windows_client_cycle(build, edition, expected, emap, index):
    assert eol.cycle_for(_win_client(build, edition), "windows", emap, index=index) == expected


def test_windows_client_ltsc_not_in_index_is_unknown(emap, index):
    # 10-1809-e-lts is not in the synthetic index -> unknown, NOT 10-1809-e / -w
    assert eol.cycle_for(_win_client(17763, "EnterpriseS"), "windows", emap, index=index) is None


def test_windows_client_uses_build_over_product_name(emap, index):
    h = _win_client(22631, "Enterprise", display="23H2", family="Windows 11")
    h["os"]["win"]["product_name"] = "Windows 10 Enterprise"  # the well-known registry quirk
    assert eol.cycle_for(h, "windows", emap, index=index) == "11-23h2-e"


def test_windows_client_current_builds_without_display_version(emap, index):
    assert eol.cycle_for(_win_client(26300, "Professional"), "windows", emap, index=index) == "11-26h2-w"
    assert eol.cycle_for(_win_client(26300, "Enterprise"), "windows", emap, index=index) == "11-26h2-e"
    assert eol.cycle_for(_win_client(28000, "Core"), "windows", emap, index=index) == "11-26h1-w"


def test_windows_client_unknown_build_uses_display_version(emap):
    h = _win_client(29999, "Professional", display="27H2")
    assert eol.cycle_for(h, "windows", emap) == "11-27h2-w"  # unverified without an index
    assert eol.cycle_for(_win_client(29999, "Professional"), "windows", emap) is None


def test_windows_server_cycle(emap, index):
    srv = _host(family="windows", id="windows", version_id="6.3.9600",
                win={"current_build": 9600, "installation_type": "Server"})
    assert eol.cycle_for(srv, "windows-server", emap, index=index) == "2012-r2"
    core = _host(family="windows", id="windows", version_id="10.0.20348",
                 win={"current_build": 20348, "installation_type": "Server Core"})
    assert eol.cycle_for(core, "windows-server", emap, index=index) == "2022"
    by_name = _host(family="windows", win={"current_build": 1, "installation_type": "Server",
                                           "product_name": "Windows Server 2012 R2 Datacenter"})
    assert eol.cycle_for(by_name, "windows-server", emap, index=index) == "2012-r2"


def _server(build, product_name=None, itype="Server"):
    return _host(family="windows", id="windows", version_id=f"10.0.{build}",
                 win={"current_build": build, "installation_type": itype, "product_name": product_name})


def test_windows_server_sac_builds(emap, index):
    # 17763 is shared by Server 2019 (LTSC) and Server 1809 (SAC); SAC product names have no year
    assert eol.cycle_for(_server(17763, "Windows Server 2019 Datacenter"), "windows-server", emap, index=index) == "2019"
    sac = _server(17763, "Windows Server Datacenter", itype="Server Core")
    assert eol.cycle_for(sac, "windows-server", emap, index=index) == "1809-sac"
    assert eol.cycle_for(_server(17763, None, itype="Server Core"), "windows-server", emap, index=index) == "1809-sac"
    assert eol.eol_status("windows-server", "1809-sac", index, TODAY)["state"] == "eol"
    assert eol.cycle_for(_server(19042, "Windows Server Standard"), "windows-server", emap, index=index) == "20h2-sac"
    assert eol.cycle_for(_server(19042), "windows-server", emap, index=index) == "20h2-sac"
    # a product-name year that contradicts the build is not guessed
    assert eol.cycle_for(_server(20348, "Windows Server 2016 Standard"), "windows-server", emap, index=index) is None
    assert eol.cycle_for(_server(17763, "Windows Server 2016 Standard"), "windows-server", emap, index=index) is None


@pytest.mark.parametrize("os_id,version,slug,expected", [
    ("ubuntu", "22.04", "ubuntu", "22.04"),
    ("debian", "12", "debian", "12"),
    ("rhel", "9.4", "rhel", "9"),
    ("almalinux", "8.10", "almalinux", "8"),
    ("rocky", "9.3", "rocky-linux", "9"),
    ("alpine", "3.19.1", "alpine-linux", "3.19"),
    ("sles", "15.5", "sles", "15.5"),
    ("centos", "7", "centos", "7"),
    ("centos", "8", "centos", None),         # Linux 8 vs Stream 8 are indistinguishable: not guessed
    ("debian", "", "debian", None),          # testing/sid has no VERSION_ID
])
def test_linux_cycle(os_id, version, slug, expected, emap):
    h = _host(family="linux", id=os_id, version_id=version)
    assert eol.cycle_for(h, slug, emap) == expected


def test_unmapped_os(emap):
    assert eol.os_cycle_candidates(_host(family="linux", id="exampleos", version_id="1"), emap) == (None, [])
    assert eol.os_cycle_candidates({"ip": "x"}, emap) == (None, [])


@pytest.mark.parametrize("rule,version,expected", [
    ("major_minor", "8.2.12", "8.2"),
    ("major_minor", "8", None),
    ("major", "20.11.0", "20"),
    ("postgresql", "15.4-1", "15"),
    ("postgresql", "9.6.24", "9.6"),
    ("openssl", "3.0.13", "3.0"),
    ("openssl", "1.1.1w", "1.1.1"),
    ("java", "1.8.0_402", "8"),
    ("java", "17.0.10", "17"),
    ("major_minor", "1:2.4.57-2", "2.4"),
    ("major", "garbage", None),
])
def test_simple_rules(rule, version, expected):
    assert eol._SIMPLE_RULES[rule](version) == expected


def test_latest_bucket(index):
    sql = index["products"]["mssqlserver"]
    assert eol._latest_bucket("13.0.1601.5", sql) == "13.0"         # older than every latest: first line
    assert eol._latest_bucket("13.0.5800.1", sql) == "13.0-sp2"
    assert eol._latest_bucket("13.0.6300.2", sql) == "13.0-sp3"
    assert eol._latest_bucket("13.0.7037.1", sql) == "13.0-sp3-acp"
    # a GDR newer than the index's SP2 latest stays on SP2, never moves up to SP3
    assert eol._latest_bucket("13.0.5900.1", sql) == "13.0-sp2"
    # a line missing from the index (SP1 = 13.0.4xxx) or newer than every line is unknown, not guessed
    assert eol._latest_bucket("13.0.4001.0", sql) is None
    assert eol._latest_bucket("13.0.9999.1", sql) is None
    assert eol._latest_bucket("16.0.4100.1", sql) == "16.0"          # single line: CU-only version
    assert eol._latest_bucket("16.0.9999.1", sql) == "16.0"
    assert eol._latest_bucket("12.0.6000.1", sql) is None
    assert eol._latest_bucket("x", sql) is None


def _exchange_host(name, version):
    h = _host(family="windows", id="windows", win={"installation_type": "Server", "current_build": 17763,
                                                   "product_name": "Windows Server 2019 Standard"})
    h["packages"] = [{"name": name, "version": version, "publisher": "Microsoft Corporation"}]
    return h


def test_exchange_cycle_from_display_name_not_build(emap, index):
    # live API: 2019 latest is 15.2.1544.36 (CU14); a CU15 install (15.2.1748.x) is past end of life
    # and must not be matched to Subscription Edition by build ordering
    cu15 = _exchange_host("Microsoft Exchange Server 2019 Cumulative Update 15", "15.2.1748.10")
    assert [(a["slug"], a["cycle"]) for a in eol.app_cycles(cu15, emap, index=index)] == [("msexchange", "2019")]
    assert eol.eol_status("msexchange", "2019", index, TODAY)["state"] == "eol"
    se = _exchange_host("Microsoft Exchange Server Subscription Edition RTM", "15.2.2562.17")
    assert [(a["slug"], a["cycle"]) for a in eol.app_cycles(se, emap, index=index)] == [("msexchange", "subscription")]
    ex16 = _exchange_host("Microsoft Exchange Server 2016 Cumulative Update 23", "15.1.2507.6")
    assert [a["cycle"] for a in eol.app_cycles(ex16, emap, index=index)] == ["2016"]
    other = _exchange_host("Microsoft Exchange Server Example Tool", "15.2.1748.10")
    assert eol.app_cycles(other, emap, index=index) == []


def test_windows_app_cycles(emap, index):
    inv = json.loads((FIX / "software-inventory.json").read_text(encoding="utf-8"))
    ws05 = next(h for h in inv["hosts"] if h["ip"] == "10.0.10.5")
    apps = {(a["slug"], a["cycle"]) for a in eol.app_cycles(ws05, emap, index=index)}
    # Python once (Core Interpreter component excluded), .NET runtime yes, .NET Framework no, 7-Zip unmapped
    assert apps == {("python", "3.8"), ("dotnet", "8.0")}
    srv = next(h for h in inv["hosts"] if h["ip"] == "10.0.20.10")
    apps = {(a["slug"], a["cycle"]) for a in eol.app_cycles(srv, emap, index=index)}
    assert apps == {("mssqlserver", "13.0-sp3"), ("msexchange", "2019")}
    # latest_bucket products (SQL Server) need the index; Exchange comes from the DisplayName
    assert {(a["slug"], a["cycle"]) for a in eol.app_cycles(srv, emap)} == {("msexchange", "2019")}


def test_linux_distro_packages_skipped_by_default(emap, index):
    h = _host(family="linux", id="ubuntu", version_id="20.04")
    h["packages"] = [{"name": "openssl", "source_name": "openssl", "version": "1:3.0.2-0ubuntu1.18", "origin": "dpkg"}]
    assert eol.app_cycles(h, emap, index=index) == []
    opted = dict(emap, apps_on_distro_packages=True)
    assert [(a["slug"], a["cycle"]) for a in eol.app_cycles(h, opted, index=index)] == [("openssl", "3.0")]


# ----------------------------------------------------------------------------- status and severity

def test_eol_status(index):
    assert eol.eol_status("windows", "11-23h2-e", index, TODAY)["state"] == "eol"
    st = eol.eol_status("windows", "10-21h2-e-lts", index, TODAY)
    assert st == {"state": "eol_soon", "eol_date": "2027-01-12", "days_left": 45,
                  "extended_support": None, "latest": "10.0.19044"}
    assert eol.eol_status("windows", "11-24h2-e", index, TODAY)["state"] == "supported"
    assert eol.eol_status("msexchange", "subscription", index, TODAY)["state"] == "supported"
    assert eol.eol_status("windows", "nope", index, TODAY)["state"] == "unknown"
    # boundary: the end date itself counts as past end of life; day 90 is "soon", day 91 is not
    assert eol.eol_status("windows", "11-23h2-e", index, dt.date(2026, 11, 10))["state"] == "eol"
    assert eol.eol_status("windows", "11-24h2-e", index, dt.date(2027, 7, 14))["state"] == "eol_soon"
    assert eol.eol_status("windows", "11-24h2-e", index, dt.date(2027, 7, 13))["state"] == "supported"
    idx = {"products": {"x": [{"cycle": "1", "eol": True}, {"cycle": "2", "eol": None}]}}
    assert eol.eol_status("x", "1", idx, TODAY)["state"] == "eol"
    assert eol.eol_status("x", "2", idx, TODAY)["state"] == "unknown"


def test_severity_rules():
    assert eol.severity_for("eol", True) == "Critical"
    assert eol.severity_for("eol", False) == "High"
    assert eol.severity_for("eol_soon", True) == "Low"
    assert eol.severity_for("supported", True) is None
    assert eol.severity_for("unknown", True) is None


# ----------------------------------------------------------------------------- findings

def _parse(path):
    out = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        k, _, v = line.partition(": ")
        out[k] = v
    return out


def test_write_eol_findings_end_to_end(eng, cache):
    res = eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    got = {f["asset_key"]: f["severity"] for f in res["findings"]}
    assert got == {
        "10.0.30.5:eol:ubuntu:20.04": "Critical",          # internet-facing per inventory.json
        "10.0.10.5:eol:windows:11-23h2-e": "High",
        "10.0.10.5:eol:python:3.8": "High",
        "10.0.10.6:eol:windows:11-23h2-w": "High",
        "10.0.10.8:eol:windows:10-22h2": "High",
        "10.0.20.10:eol:windows-server:2012-r2": "High",
        "10.0.20.10:eol:mssqlserver:13.0-sp3": "High",
        "10.0.20.10:eol:msexchange:2019": "High",
        "10.0.30.8:eol:alpine-linux:3.19": "High",
        "10.0.10.5:eol:dotnet:8.0": "Low",
        "10.0.10.7:eol:windows:10-21h2-e-lts": "Low",
        "10.0.30.6:eol:debian:11": "Low",
    }
    # unreachable, non-credentialed, unmapped and ambiguous hosts never produce findings
    for ip in ("10.0.30.9", "10.0.30.10", "10.0.30.11", "10.0.30.12", "10.0.30.7"):
        assert not any(k.startswith(ip + ":") for k in got)
    # deterministic numbering: severity desc, then asset key asc
    assert [f["id"] for f in res["findings"]][:2] == ["F-EOL-01", "F-EOL-02"]
    assert res["findings"][0]["asset_key"] == "10.0.30.5:eol:ubuntu:20.04"
    files = sorted((eng / "findings").glob("f-eol-*.md"))
    assert len(files) == 12
    first = _parse(eng / "findings" / "f-eol-01-10_0_30_5_eol_ubuntu_20_04.md")
    assert first["check_id"] == "credentialed-eol"
    assert first["confidence"] == "confirmed (credentialed)"
    assert first["match_source"] == "endoflife.date"
    assert first["status"] == "candidate"
    assert first["cve"] == "n/a (no CVE)"
    assert "2025-05-31" in first["title"]
    assert "2030-04-02" in first["remediation"]  # extended support mentioned, severity unchanged
    for p in files:
        assert all("\n" not in v for v in _parse(p).values())
    hosts = {h["ip"]: h for h in res["hosts"]}
    assert len(hosts) == 11
    assert hosts["10.0.30.7"]["os_state"] == "supported"
    assert hosts["10.0.30.9"]["os_state"] == "unknown"


def test_check_result_recorded(eng, cache):
    from axoltek.guard.check_results import load_check_results
    eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    recs = [r for r in load_check_results(eng) if r["check_id"] == "credentialed-eol"]
    assert recs and recs[-1]["result"] == "fail"
    rec = recs[-1]
    assert rec["collector"] == "eol" and rec["targets_total"] == 11
    assert rec["targets_ok"] == 9  # centos 8 and the unknown distro are not evaluated
    assert "10.0.30.7:eol:rhel:9" in rec["passed_asset_keys"]
    assert "10.0.30.5:eol:ubuntu:20.04" in rec["failed_asset_keys"]
    assert (eng / "evidence" / "check-results" / f"{RUN_ID}__eol.jsonl").exists()


def test_rerun_is_idempotent_and_keeps_other_findings(eng, cache):
    (eng / "findings").mkdir()
    keep = eng / "findings" / "f-vuln-cred-01-x.md"
    keep.write_text("id: F-VULN-CRED-01\n", encoding="utf-8")
    stale = eng / "findings" / "f-eol-99-old.md"
    stale.write_text("id: F-EOL-99\n", encoding="utf-8")
    eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    first = sorted(p.name for p in (eng / "findings").glob("*.md"))
    eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    assert sorted(p.name for p in (eng / "findings").glob("*.md")) == first
    assert keep.exists() and not stale.exists()


def test_distributed_layout_is_read(tmp_path, cache):
    e = tmp_path / "eng"
    (e / "assets" / "collector-a").mkdir(parents=True)
    shutil.copy(FIX / "software-inventory.json", e / "assets" / "collector-a" / "software-inventory.json")
    res = eol.write_eol_findings(str(e), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    # no inventory.json: private 10.x addresses are not internet-facing, so Ubuntu 20.04 is High
    sev = {f["asset_key"]: f["severity"] for f in res["findings"]}
    assert sev["10.0.30.5:eol:ubuntu:20.04"] == "High"
    assert len(sev) == 12


def _write_inv(eng_dir, hosts, sub=None):
    d = eng_dir / "assets" / sub if sub else eng_dir / "assets"
    d.mkdir(parents=True, exist_ok=True)
    (d / "software-inventory.json").write_text(json.dumps(
        {"schema": "axoltek.software-inventory/1", "hosts": hosts}), encoding="utf-8")


def _linux(ip, collector, collected_at, version):
    return {"ip": ip, "collector": collector, "run_id": RUN_ID, "collected_at": collected_at,
            "reach_status": "ok", "os": {"family": "linux", "id": "ubuntu", "version_id": version},
            "packages": []}


def test_one_entry_per_ip_newest_wins(tmp_path, cache):
    e = tmp_path / "eng"
    # older ssh read saw 20.04; newer ssh+sudo read after the upgrade sees 24.04
    _write_inv(e, [_linux("10.0.40.5", "ssh", "2026-11-01T00:00:00Z", "20.04")], sub="collector-a")
    _write_inv(e, [_linux("10.0.40.5", "ssh+sudo", "2026-11-27T00:00:00Z", "24.04")], sub="collector-b")
    hosts = eol.credentialed_hosts(e)
    assert [(h["ip"], h["collector"]) for h in hosts] == [("10.0.40.5", "ssh+sudo")]
    res = eol.write_eol_findings(str(e), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    assert res["findings"] == []
    assert [h["ip"] for h in res["hosts"]] == ["10.0.40.5"]
    # reversed ages: the newer 20.04 read wins and is reported
    e2 = tmp_path / "eng2"
    _write_inv(e2, [_linux("10.0.40.5", "ssh", "2026-11-27T00:00:00Z", "20.04")], sub="collector-a")
    _write_inv(e2, [_linux("10.0.40.5", "ssh+sudo", "2026-11-01T00:00:00Z", "24.04")], sub="collector-b")
    res = eol.write_eol_findings(str(e2), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    assert [f["asset_key"] for f in res["findings"]] == ["10.0.40.5:eol:ubuntu:20.04"]
    # same collected_at: ssh+sudo wins over ssh
    e3 = tmp_path / "eng3"
    _write_inv(e3, [_linux("10.0.40.5", "ssh", "2026-11-27T00:00:00Z", "20.04")], sub="collector-a")
    _write_inv(e3, [_linux("10.0.40.5", "ssh+sudo", "2026-11-27T00:00:00Z", "24.04")], sub="collector-b")
    assert [h["collector"] for h in eol.credentialed_hosts(e3)] == ["ssh+sudo"]


def test_invalid_ip_never_reaches_a_finding(tmp_path, cache):
    e = tmp_path / "eng"
    _write_inv(e, [_linux("10.0.0.5\nseverity: Info", "ssh", "2026-11-27T00:00:00Z", "20.04"),
                   _linux("not-an-ip", "ssh", "2026-11-27T00:00:00Z", "20.04")])
    assert eol.credentialed_hosts(e) == []
    res = eol.write_eol_findings(str(e), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    assert res["findings"] == []
    assert not list((e / "findings").glob("f-eol-*.md"))


def test_missing_index_writes_nothing_and_keeps_old_findings(eng, tmp_path):
    (eng / "findings").mkdir()
    old = eng / "findings" / "f-eol-01-old.md"
    old.write_text("id: F-EOL-01\n", encoding="utf-8")
    res = eol.write_eol_findings(str(eng), cache_dir=tmp_path / "empty", today=TODAY, run_id=RUN_ID)
    assert res["findings"] == [] and res["note_key"] == "vulndata.eol_missing"
    assert old.exists()
    from axoltek.guard.check_results import load_check_results
    assert [r["result"] for r in load_check_results(eng) if r["check_id"] == "credentialed-eol"] == ["skipped"]


def test_no_credentialed_hosts(tmp_path, cache):
    e = tmp_path / "eng"
    (e / "assets").mkdir(parents=True)
    res = eol.write_eol_findings(str(e), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    assert res["findings"] == [] and res["note_key"] == "vulndata.eol_no_hosts"
    assert not (e / "findings").exists()


def test_bad_run_id_refused(eng, cache):
    res = eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id="bad")
    assert res["note_key"] == "vulndata.eol_bad_run_id"
    assert not (eng / "findings").exists()


def test_report_parser_keeps_eol_keys(eng, cache):
    from axoltek.report.model import parse_finding_markdown
    eol.write_eol_findings(str(eng), cache_dir=cache, today=TODAY, run_id=RUN_ID)
    p = next((eng / "findings").glob("f-eol-01-*.md"))
    f = parse_finding_markdown(p)
    assert f.get("check_id") == "credentialed-eol"
    assert f.get("asset_key") == "10.0.30.5:eol:ubuntu:20.04"
    assert f.get("confidence") == "confirmed (credentialed)"


def test_cli(eng, cache, capsys):
    rc = eol.main([str(eng), "--cache-dir", str(cache), "--today", "2026-11-28"])
    assert rc == 0
    assert "12 finding(s)" in capsys.readouterr().out
    assert eol.main([str(eng), "--today", "28/11/2026"]) == 2
    assert eol.main([str(eng / "missing")]) == 2
    assert eol.main([]) == 2


# ----------------------------------------------------------------------------- sync (fake opener)

class _Resp:
    def __init__(self, body: bytes, url: str, code: int = 200):
        self._buf = io.BytesIO(body)
        self._url = url
        self._code = code
        self.headers = {}

    def read(self, n=-1):
        return self._buf.read(n)

    def geturl(self):
        return self._url

    def getcode(self):
        return self._code

    def close(self):
        pass


def _v1(slug, cycle="1.0", eol_date="2030-01-01"):
    return json.dumps({"schema_version": "1.2.0", "result": {"name": slug, "releases": [
        {"name": cycle, "isEol": False, "eolFrom": eol_date, "isLts": False, "latest": {"name": cycle + ".1"}}]}}).encode()


def _map(slugs):
    m = eol.load_eol_map()
    return dict(m, sync_slugs=list(slugs))


def test_sync_v1_with_legacy_fallback_and_last_good(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "manifest.json").write_text(json.dumps({"schema": "axoltek.intel-cache/1", "sources": {
        "endoflife": {"file": "eol/index.json", "license": "MIT (endoflife.date)", "attribution": "x",
                      "fetched_at": None}}}), encoding="utf-8")
    # previous index holds a good copy of "gamma"
    (cache / "eol").mkdir()
    (cache / "eol" / "index.json").write_text(json.dumps({"schema": eol.INDEX_SCHEMA, "built": "x", "products": {
        "gamma": [{"cycle": "9", "eol": "2020-01-01", "support": None, "extendedSupport": None,
                   "lts": False, "latest": None}]}}), encoding="utf-8")
    legacy = json.dumps([{"cycle": "2", "eol": "2031-01-01", "lts": False, "latest": "2.4"}]).encode()
    seen = []

    def opener(req, timeout=None):
        url = req.full_url
        seen.append(url)
        assert req.get_header("User-agent") == feed_fetch.USER_AGENT
        if url.endswith("/api/v1/products/alpha/"):
            return _Resp(_v1("alpha"), url)
        if url.endswith("/api/v1/products/beta/"):
            raise feed_fetch.FeedError("HTTP 404")
        if url.endswith("/api/beta.json"):
            return _Resp(legacy, url)
        return _Resp(b"<html>nope</html>", url)  # gamma: both fail validation

    r = eol.sync(cache, opener=opener, eol_map=_map(["alpha", "beta", "gamma"]), rate_limit_s=0,
                 now_fn=lambda: dt.datetime(2026, 11, 28, 1, 2, 3, tzinfo=dt.timezone.utc))
    assert r["ok"] is True and r["note_key"] == "vulndata.eol_sync_partial"
    assert r["slugs_ok"] == ["alpha", "beta"] and r["slugs_failed"] == ["gamma"]
    assert all(u.startswith("https://endoflife.date/") for u in seen)
    idx = eol.load_index(cache)
    assert idx["built"] == "2026-11-28T01:02:03Z"
    assert idx["products"]["alpha"][0]["cycle"] == "1.0"
    assert idx["products"]["beta"][0]["cycle"] == "2"
    assert idx["products"]["gamma"][0]["cycle"] == "9"  # last good copy kept
    assert not (cache / "eol" / "raw").exists()  # raw documents not kept
    man = json.loads((cache / "manifest.json").read_text(encoding="utf-8"))
    assert man["sources"]["endoflife"]["fetched_at"] == "2026-11-28T01:02:03Z"
    assert man["sources"]["endoflife"]["license"] == "MIT (endoflife.date)"
    assert len(man["sources"]["endoflife"]["snapshot_sha256"]) == 64


def test_sync_total_failure_keeps_index_and_manifest(tmp_path):
    cache = tmp_path / "cache"
    (cache / "eol").mkdir(parents=True)
    shutil.copy(FIX / "index.json", cache / "eol" / "index.json")
    before = (cache / "eol" / "index.json").read_bytes()

    def opener(req, timeout=None):
        raise OSError("offline")

    r = eol.sync(cache, opener=opener, eol_map=_map(["alpha"]), rate_limit_s=0)
    assert r["ok"] is False and r["note_key"] == "vulndata.eol_sync_failed"
    assert (cache / "eol" / "index.json").read_bytes() == before
    assert not (cache / "manifest.json").exists()


def test_sync_refuses_off_allowlist_redirect(tmp_path):
    cache = tmp_path / "cache"

    def opener(req, timeout=None):
        return _Resp(_v1("alpha"), "https://evil.example/products/alpha/")

    r = eol.sync(cache, opener=opener, eol_map=_map(["alpha"]), rate_limit_s=0)
    assert r["ok"] is False
    assert eol.load_index(cache) is None


def test_sync_downloads_full_fixed_list_not_host_products(tmp_path, emap):
    asked = []

    def opener(req, timeout=None):
        asked.append(req.full_url)
        slug = req.full_url.rstrip("/").split("/")[-1]
        return _Resp(_v1(slug), req.full_url)

    r = eol.sync(tmp_path / "c", opener=opener, rate_limit_s=0)
    assert r["ok"] is True and not r["slugs_failed"]
    assert [u.rstrip("/").split("/")[-1] for u in asked] == emap["sync_slugs"]

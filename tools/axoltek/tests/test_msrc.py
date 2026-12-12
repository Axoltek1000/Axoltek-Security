# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/msrc: CVRF v3 index, Windows product mapping, build/KB matching, grouping and sync.

Offline only: every download goes through an injected fake opener. The CVRF documents under
fixtures/vulncontent/msrc/ are SYNTHETIC (made-up CVE ids 2026-9xxxx, KB numbers 599xxxx and product
ids 9000x); only the product names follow Microsoft's public naming so the mapping can be tested.
"""
import copy
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek import i18n
from axoltek.intel import feed_fetch as ff
from axoltek.intel import msrc

FIX = Path(__file__).resolve().parent / "fixtures" / "vulncontent" / "msrc"
NOW = datetime(2026, 11, 28, 3, 0, 0, tzinfo=timezone.utc)


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def index():
    return msrc.build_index([_load("cvrf-2026-Oct.json"), _load("cvrf-2026-Nov.json")],
                            ["2026-Oct", "2026-Nov"], built="2026-11-28T03:00:00Z")


def win(build, ubr, *, arch="x64", itype="Client", product_name="Windows 10 Enterprise", hotfixes=()):
    return {"ip": "192.0.2.10", "hostname": "ws-example", "hotfixes": list(hotfixes),
            "os": {"family": "windows", "id": "windows",
                   "win": {"product_name": product_name, "current_build": build, "ubr": ubr,
                           "installation_type": itype, "arch": arch}}}


# ----------------------------------------------------------------------------- index

def test_build_index_shape(index):
    assert index["schema"] == "axoltek.msrc-index/1"
    assert index["months"] == ["2026-Nov", "2026-Oct"]
    assert index["products"]["90001"] == "Windows 11 Version 23H2 for x64-based Systems"
    assert set(index["cves"]) == {"CVE-2026-90101", "CVE-2026-90201", "CVE-2026-90202"}
    c = index["cves"]["CVE-2026-90201"]
    assert c["severity"] == "Critical" and c["exploited"] is True and c["cvss"] == 8.8
    assert c["title"].startswith("Synthetic Example Service")
    f = [x for x in c["fixes"] if x["pid"] == "90001"]
    assert f == [{"pid": "90001", "kb": "5990101", "fixedBuild": "10.0.22631.4460",
                  "supersedes": "5990001", "month": "2026-Nov"}]


def test_build_index_skips_non_kb_and_non_vendor_fix(index):
    old = index["cves"]["CVE-2026-90101"]
    assert old["exploited"] is False and old["severity"] == "Important"
    kbs = {(f["pid"], f["kb"]) for f in old["fixes"]}
    assert kbs == {("90001", "5990001"), ("90002", "5990002"), ("90003", "5990002"), ("90005", "5990005")}
    no_build = [f for f in old["fixes"] if f["pid"] == "90005"][0]
    assert no_build["fixedBuild"] is None and no_build["supersedes"] is None


def test_build_index_merges_repeated_cve_and_tolerates_junk():
    nov = _load("cvrf-2026-Nov.json")
    rerelease = copy.deepcopy(nov)
    rerelease["Vulnerability"][1]["Threats"][1]["Description"]["Value"] = "Exploited:Yes"
    idx = msrc.build_index([nov, rerelease, {"junk": True}, "not a dict"], ["2026-Nov"])
    c = idx["cves"]["CVE-2026-90202"]
    assert c["exploited"] is True
    assert len(c["fixes"]) == 2  # duplicates collapsed


def test_build_index_fallback_month_when_tracking_missing():
    doc = _load("cvrf-2026-Oct.json")
    doc["DocumentTracking"] = {}
    idx = msrc.build_index([doc], ["2026-Oct"])
    assert idx["months"] == ["2026-Oct"]
    assert idx["cves"]["CVE-2026-90101"]["fixes"][0]["month"] == "2026-Oct"


# ----------------------------------------------------------------------------- product mapping

def test_shipped_product_map_is_consistent():
    pm = msrc.load_product_map()
    builds = [r["build"] for r in pm["client"]]
    assert len(builds) == len(set(builds))
    sbuilds = [r["build"] for r in pm["server"]]
    assert len(sbuilds) == len(set(sbuilds))
    for r in pm["client"]:
        for n in r["names"]:
            assert n.lower().startswith("windows 11") == (r["build"] >= pm["win11_min_build"])


def test_win11_productname_quirk_maps_by_build(index):
    # Registry ProductName still says "Windows 10" on Windows 11: the build decides.
    assert msrc.map_host_products(win(22631, 4460, product_name="Windows 10 Pro"), index) == ["90001"]
    assert msrc.expected_product_names(win(22631, 1)) == ["Windows 11 Version 23H2 for x64-based Systems"]


def test_win11_arm64_and_win10(index):
    assert msrc.map_host_products(win(22631, 4460, arch="ARM64"), index) == ["90004"]
    assert msrc.map_host_products(win(19045, 5000, arch="AMD64"), index) == ["90005"]


def test_server_and_server_core(index):
    srv = win(20348, 2800, itype="Server", product_name="Windows Server 2022 Datacenter")
    core = win(20348, 2800, itype="Server Core", product_name="Windows Server 2022 Datacenter")
    assert msrc.map_host_products(srv, index) == ["90002"]
    assert msrc.map_host_products(core, index) == ["90003"]
    assert msrc.expected_product_names(win(14393, 1, itype="Server")) == ["Windows Server 2016"]
    assert msrc.expected_product_names(win(17763, 1, itype="Server Core")) == \
        ["Windows Server 2019 (Server Core installation)"]
    assert msrc.expected_product_names(win(26100, 1, itype="Server")) == ["Windows Server 2025"]
    assert msrc.expected_product_names(win(26100, 1, itype="Client")) == \
        ["Windows 11 Version 24H2 for x64-based Systems"]
    # Windows 10 LTSC client on a server build number stays a client product
    assert msrc.expected_product_names(win(17763, 1, itype="Client")) == \
        ["Windows 10 Version 1809 for x64-based Systems"]


@pytest.mark.parametrize("host", [
    win(22631, 4460, arch=None),                                    # unknown architecture
    win(22631, 4460, arch="mips"),
    win(26100, 100, arch="arm"),                                   # 32-bit ARM: never guess arm64
    win(19041, 100),                                               # build not in the map (EOL 2004)
    win(20348, 1, itype="", product_name="Windows Server 2022 Standard"),  # Core vs full unknown
    win(20348, 1, itype="Server", arch="arm64"),
    win(20348, 1, itype="Nano Server"),
    win(25398, 1, itype="Server"),                                 # 23H2 edition is Core-only
    {"os": {"family": "linux", "win": None}},
    {"os": {"family": "windows", "win": {"current_build": "x"}}},
    {},
])
def test_ambiguous_mapping_is_empty(index, host):
    assert msrc.map_host_products(host, index) == []
    assert msrc.host_status(host, [], index) == {}


def test_product_not_in_downloaded_data_is_no_data(index):
    # Server 2019 is mapped by the table but the (synthetic) index does not list it.
    host = win(17763, 6000, itype="Server")
    ev = msrc.evaluate_host(host, index)
    assert ev["evaluated"] is False and ev["note_key"] == msrc.NOTE_UNMAPPED and ev["cves"] == {}


def test_evaluate_host_notes(index):
    assert msrc.evaluate_host(win(22631, 1), None)["note_key"] == msrc.NOTE_MISSING
    linux = {"os": {"family": "linux", "osv_ecosystem": "Debian:12", "win": None}}
    assert msrc.evaluate_host(linux, index)["note_key"] == msrc.NOTE_NOT_WINDOWS
    ev = msrc.evaluate_host(win(22631, 4300), index)
    assert ev["evaluated"] is True and ev["installed"] == "10.0.22631.4300"
    assert ev["products"] == ["Windows 11 Version 23H2 for x64-based Systems"]


# ----------------------------------------------------------------------------- matching

def test_build_compare_vulnerable_and_patched(index):
    st = msrc.host_status(win(22631, 4300)["os"], [], index)
    assert st["CVE-2026-90101"]["status"] == "patched"
    assert st["CVE-2026-90101"]["origin"] == "msrc-build" and st["CVE-2026-90101"]["authoritative"]
    v = st["CVE-2026-90201"]
    assert v["status"] == "vulnerable" and v["authoritative"] is True and v["origin"] == "msrc-build"
    assert v["installed"] == "10.0.22631.4300" and v["fixed"] == "10.0.22631.4460"
    assert v["kb"] == "KB5990101" and v["source"] == "msrc" and v["month"] == "2026-Nov"

    up = msrc.host_status(win(22631, 4460)["os"], [], index)
    assert {e["status"] for e in up.values()} == {"patched"}
    newer = msrc.host_status(win(22631, 9999)["os"], [], index)
    assert {e["status"] for e in newer.values()} == {"patched"}
    old = msrc.host_status(win(22631, 4000)["os"], [], index)
    assert {e["status"] for e in old.values()} == {"vulnerable"}


def test_running_build_beats_installed_kb(index):
    # KB listed as installed but the running build is lower (e.g. pending restart): still vulnerable.
    st = msrc.host_status(win(22631, 4300)["os"], ["KB5990101"], index)
    assert st["CVE-2026-90201"]["status"] == "vulnerable"


def test_kb_supersedence_chain(index):
    host = win(19045, 5000)
    # Only the newest November KB is listed; it supersedes the October KB that fixed CVE-2026-90101.
    st = msrc.host_status(host, ["KB5990105"], index)
    assert st["CVE-2026-90101"]["status"] == "patched"
    assert st["CVE-2026-90101"]["origin"] == "msrc-hotfix" and st["CVE-2026-90101"]["authoritative"]
    assert st["CVE-2026-90101"]["kb"] == "KB5990105"
    assert st["CVE-2026-90201"]["status"] == "patched"

    oct_only = msrc.host_status(host, ["kb5990005"], index)
    assert oct_only["CVE-2026-90101"]["status"] == "patched"
    # November KB absent: never "vulnerable" from a missing hotfix, only unknown (non-authoritative)
    assert oct_only["CVE-2026-90201"]["status"] == "unknown"
    assert oct_only["CVE-2026-90201"]["authoritative"] is False
    assert oct_only["CVE-2026-90201"]["origin"] is None

    none = msrc.host_status(host, [], index)
    assert {e["status"] for e in none.values()} == {"unknown"}
    assert not any(e["authoritative"] for e in none.values())


def test_missing_ubr_falls_back_to_kb(index):
    host = win(22631, None)
    st = msrc.host_status(host, ["KB5990101"], index)
    assert st["CVE-2026-90201"]["status"] == "patched"
    assert st["CVE-2026-90201"]["origin"] == "msrc-hotfix"
    assert msrc.host_status(host, [], index)["CVE-2026-90201"]["status"] == "unknown"


def _mini_index(fixes):
    return {"schema": msrc.INDEX_SCHEMA, "built": "x", "months": ["2026-Nov"],
            "products": {"1": "Windows 11 Version 24H2 for x64-based Systems"},
            "cves": {"CVE-2026-99999": {"title": "t", "severity": "Important", "cvss": 7.0,
                                        "exploited": False, "fixes": fixes}}}


def test_between_two_fix_builds_needs_kb():
    # e.g. a hotpatch build and a cumulative-update build for the same CVE
    idx = _mini_index([
        {"pid": "1", "kb": "5991001", "fixedBuild": "10.0.26100.4000", "supersedes": None, "month": "2026-Nov"},
        {"pid": "1", "kb": "5991002", "fixedBuild": "10.0.26100.4300", "supersedes": None, "month": "2026-Nov"}])
    host = win(26100, 4100)
    assert msrc.host_status(host, [], idx)["CVE-2026-99999"]["status"] == "unknown"
    hit = msrc.host_status(host, ["KB5991001"], idx)["CVE-2026-99999"]
    assert hit["status"] == "patched" and hit["origin"] == "msrc-hotfix"
    assert msrc.host_status(win(26100, 3900), [], idx)["CVE-2026-99999"]["status"] == "vulnerable"
    assert msrc.host_status(win(26100, 4300), [], idx)["CVE-2026-99999"]["status"] == "patched"


def test_fixed_build_on_other_build_line_is_not_compared():
    idx = _mini_index([{"pid": "1", "kb": "5991003", "fixedBuild": "10.0.26200.5000",
                        "supersedes": None, "month": "2026-Nov"}])
    st = msrc.host_status(win(26100, 100), [], idx)["CVE-2026-99999"]
    assert st["status"] == "unknown" and st["authoritative"] is False


def test_below_build_but_other_fix_kb_installed_is_patched():
    # The comparable cumulative update is above the running build, but a second fix for the same CVE
    # (hotpatch / security-only KB, no fixedBuild) is installed: patched, never an authoritative FP.
    idx = _mini_index([
        {"pid": "1", "kb": "5991002", "fixedBuild": "10.0.26100.4300", "supersedes": None, "month": "2026-Nov"},
        {"pid": "1", "kb": "5991001", "fixedBuild": None, "supersedes": None, "month": "2026-Nov"}])
    hit = msrc.host_status(win(26100, 4100), ["KB5991001"], idx)["CVE-2026-99999"]
    assert hit["status"] == "patched" and hit["origin"] == "msrc-hotfix" and hit["authoritative"]
    assert hit["kb"] == "KB5991001"
    # Only the comparable KB itself installed (pending restart): the running build still decides.
    assert msrc.host_status(win(26100, 4100), ["KB5991002"], idx)["CVE-2026-99999"]["status"] == "vulnerable"
    assert msrc.host_status(win(26100, 4100), [], idx)["CVE-2026-99999"]["status"] == "vulnerable"


def _r2_index():
    return {"schema": msrc.INDEX_SCHEMA, "built": "x", "months": ["2026-Nov"],
            "products": {"7": "Windows Server 2012 R2"},
            "cves": {"CVE-2026-99998": {"title": "t", "severity": "Important", "cvss": 7.5,
                                        "exploited": False,
                                        "fixes": [{"pid": "7", "kb": "5991020", "fixedBuild": "6.3.9600.22000",
                                                   "supersedes": None, "month": "2026-Nov"}]}}}


def test_server_2012_r2_uses_6_3_build_line():
    idx = _r2_index()
    low = win(9600, 21990, itype="Server", product_name="Windows Server 2012 R2 Standard")
    assert msrc.host_build(low) == "6.3.9600.21990"
    st = msrc.host_status(low, [], idx)["CVE-2026-99998"]
    assert st["status"] == "vulnerable" and st["origin"] == "msrc-build" and st["authoritative"]
    assert st["installed"] == "6.3.9600.21990"
    ev = msrc.evaluate_host(low, idx)
    assert ev["evaluated"] and ev["installed"] == "6.3.9600.21990"
    for ubr in (22000, 22100):
        ok = msrc.host_status(win(9600, ubr, itype="Server"), [], idx)["CVE-2026-99998"]
        assert ok["status"] == "patched" and ok["origin"] == "msrc-build"
    assert msrc.host_build(win(9200, 5)) == "6.2.9200.5"
    assert msrc.host_build(win(26100, 5)) == "10.0.26100.5"


def test_junk_index_entries_are_ignored():
    idx = _mini_index([{"pid": "1", "kb": "5991002", "fixedBuild": "10.0.26100.4300",
                        "supersedes": None, "month": "2026-Nov"}])
    idx["cves"]["CVE-2026-1"] = "junk"
    idx["cves"]["CVE-2026-2"] = {"fixes": ["junk", {"pid": "1", "kb": "5991003", "fixedBuild": 12345,
                                                     "supersedes": "KB5991002", "month": "2026-Nov"}]}
    idx["cves"]["CVE-2026-3"] = {"fixes": "junk"}
    st = msrc.host_status(win(26100, 4100), [], idx)
    assert st["CVE-2026-99999"]["status"] == "vulnerable"
    assert "CVE-2026-1" not in st and "CVE-2026-3" not in st
    assert st["CVE-2026-2"]["status"] == "unknown"  # non-string fixedBuild is not compared
    assert msrc.evaluate_host(win(26100, 4100), idx)["evaluated"] is True


def test_supersedence_cycle_terminates():
    idx = _mini_index([
        {"pid": "1", "kb": "5991010", "fixedBuild": None, "supersedes": "5991011", "month": "2026-Nov"},
        {"pid": "1", "kb": "5991011", "fixedBuild": None, "supersedes": "5991010", "month": "2026-Nov"}])
    assert msrc.host_status(win(26100, 1), ["KB5991999"], idx)["CVE-2026-99999"]["status"] == "unknown"


# ----------------------------------------------------------------------------- grouping

def test_group_host_one_finding_with_primary_and_related(index):
    host = win(22631, 4000)
    st = msrc.host_status(host, [], index)
    g = msrc.group_host("192.0.2.10", st, hostname="ws-example")
    assert g["kb"] == "KB5990101" and g["month"] == "2026-Nov"
    # Exploited beats higher CVSS
    assert g["cve"] == "CVE-2026-90201"
    assert g["related_cves"] == ["CVE-2026-90202", "CVE-2026-90101"]
    assert g["asset_key"] == "192.0.2.10:CVE-2026-90201"
    assert g["count"] == 3 and g["exploited_count"] == 1
    assert g["severity"] == "Critical" and g["check_id"] == "cve-on-host"
    assert g["confidence"] == "confirmed (credentialed)" and g["match_source"] == "msrc"
    assert g["installed_version"] == "10.0.22631.4000" and g["fixed_version"] == "10.0.22631.4460"
    assert g["title"] == ("ws-example is missing the 2026-Nov Windows security update (KB5990101): "
                          "3 vulnerabilities, 1 exploited in the wild")
    assert g["title_key"] in i18n.CATALOG and g["remediation_key"] in i18n.CATALOG
    assert "KB5990101" in g["remediation"]


def test_group_host_kev_priority_and_uniqueness(index):
    st = msrc.host_status(win(22631, 4000), [], index)
    g = msrc.group_host("192.0.2.10", st, kev={"CVE-2026-90202"})
    assert g["cve"] == "CVE-2026-90202" and g["exploited_count"] == 2 and g["kev_count"] == 1
    g2 = msrc.group_host("192.0.2.10", st, taken={"CVE-2026-90201"})
    assert g2["cve"] == "CVE-2026-90202"
    g3 = msrc.group_host("192.0.2.10", st, taken=set(st))
    assert g3["asset_key"] == "192.0.2.10:CVE-2026-90201:windows-os"
    # EPSS orders when KEV/exploited tie
    g4 = msrc.group_host("192.0.2.10", {k: v for k, v in st.items() if k != "CVE-2026-90201"},
                         epss={"CVE-2026-90101": 0.9})
    assert g4["cve"] == "CVE-2026-90101"


def test_group_host_partial_and_none(index):
    st = msrc.host_status(win(22631, 4300), [], index)
    g = msrc.group_host("192.0.2.10", st)
    assert g["count"] == 2 and "CVE-2026-90101" not in g["cves"]
    assert g["title"].startswith("192.0.2.10 is missing")
    assert msrc.group_host("192.0.2.10", msrc.host_status(win(22631, 4460), [], index)) is None
    # unknown-only statuses never produce a finding
    assert msrc.group_host("192.0.2.10", msrc.host_status(win(19045, 1), [], index)) is None


def test_group_host_related_cap():
    st = {f"CVE-2026-{10000 + i}": {"status": "vulnerable", "source": "msrc", "month": "2026-Nov",
                                    "kb": "KB5990101", "fixed": "10.0.22631.4460", "severity": "Important",
                                    "cvss": 5.0, "exploited": False} for i in range(250)}
    g = msrc.group_host("192.0.2.10", st)
    assert len(g["related_cves"]) == 200 and g["related_cves_more"] == 49
    assert g["related_cves_text"].endswith("(+49 more)")


# ----------------------------------------------------------------------------- sync

class FakeResp:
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


class FakeOpener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        url = req.full_url
        if url not in self.routes:
            return FakeResp(b"<html>not found</html>", url, code=404)
        return FakeResp(self.routes[url], url)


@pytest.fixture
def no_sleep(monkeypatch):
    sleeps = []
    monkeypatch.setattr(ff, "_sleep", lambda s: sleeps.append(s))
    ff._LAST_REQUEST.clear()
    yield sleeps
    ff._LAST_REQUEST.clear()


def _routes():
    return {
        msrc.UPDATES_URL: (FIX / "updates.json").read_bytes(),
        f"{msrc.BASE}/cvrf/2026-Oct": (FIX / "cvrf-2026-Oct.json").read_bytes(),
        f"{msrc.BASE}/cvrf/2026-Nov": (FIX / "cvrf-2026-Nov.json").read_bytes(),
    }


def test_select_months_window():
    ids = ["1999-Sep", "2024-Jan", "2026-Oct", "2026-Nov", "2026-Dec", "2026-Nov-B", None, 5]
    assert msrc.select_months(ids, 2, NOW) == ["2026-Nov", "2026-Oct"]
    assert msrc.select_months(ids, 24, NOW) == ["2026-Nov", "2026-Oct"]
    assert msrc.select_months(ids, 36, NOW) == ["2026-Nov", "2026-Oct", "2024-Jan"]


def test_sync_builds_index_and_cleans_raw(tmp_path, no_sleep):
    cache = tmp_path / "intel-cache"
    cache.mkdir()
    (cache / "manifest.json").write_text(json.dumps({"schema": "axoltek.intel-cache/1", "sources": {
        "msrc": {"license": "test", "attribution": "test", "redistribution": "runtime-only", "seed": "none"}}}),
        encoding="utf-8")
    op = FakeOpener(_routes())
    res = msrc.sync(cache, months=24, opener=op, now_fn=lambda: NOW)
    assert res["ok"] is True, res
    assert res["note_key"] == msrc.NOTE_OK and res["records"] == 3
    assert res["note_params"] == {"months": 2, "records": 3}
    assert "[" not in i18n.CATALOG[res["note_key"]].format(**res["note_params"])
    assert res["months"] == ["2026-Nov", "2026-Oct"] and res["manifest_recorded"] is True
    urls = [r.full_url for r in op.requests]
    assert urls == [msrc.UPDATES_URL, f"{msrc.BASE}/cvrf/2026-Nov", f"{msrc.BASE}/cvrf/2026-Oct"]
    assert all(r.get_header("Accept") == "application/json" for r in op.requests)
    assert all(r.get_header("User-agent") == ff.USER_AGENT for r in op.requests)
    # rate limit: a wait was requested between consecutive requests to the same host
    assert len(no_sleep) == 2
    idx = msrc.load_index(cache)
    assert idx is not None and set(idx["cves"]) == {"CVE-2026-90101", "CVE-2026-90201", "CVE-2026-90202"}
    raw_sha = json.loads((cache / msrc.RAW_SHA_REL).read_text(encoding="utf-8"))
    assert set(raw_sha) == {"2026-Oct", "2026-Nov"}
    assert not (cache / "msrc" / "raw").exists()
    assert not (cache / "msrc" / "updates.json").exists()
    man = json.loads((cache / "manifest.json").read_text(encoding="utf-8"))
    assert man["sources"]["msrc"]["fetched_at"] == "2026-11-28T03:00:00Z"
    assert man["sources"]["msrc"]["snapshot_sha256"] == res["sha256"]
    assert man["sources"]["msrc"]["license"] == "test"


def test_sync_without_manifest_registration_still_ok(tmp_path, no_sleep):
    res = msrc.sync(tmp_path, months=2, opener=FakeOpener(_routes()), now_fn=lambda: NOW)
    assert res["ok"] is True and res["manifest_recorded"] is False
    assert not (tmp_path / "manifest.json").exists()


def test_sync_failure_keeps_previous_index(tmp_path, no_sleep):
    ok = msrc.sync(tmp_path, months=2, opener=FakeOpener(_routes()), now_fn=lambda: NOW)
    assert ok["ok"]
    before = (tmp_path / msrc.INDEX_REL).read_bytes()
    routes = _routes()
    routes[f"{msrc.BASE}/cvrf/2026-Oct"] = b"<html>captive portal</html>"
    res = msrc.sync(tmp_path, months=2, opener=FakeOpener(routes), now_fn=lambda: NOW)
    assert res["ok"] is False and res["note_key"] == msrc.NOTE_SYNC_FAILED and res["error"]
    assert res["note_params"] == {}
    assert (tmp_path / msrc.INDEX_REL).read_bytes() == before
    assert not (tmp_path / "msrc" / "raw").exists()


def test_sync_bad_updates_listing(tmp_path, no_sleep):
    routes = _routes()
    routes[msrc.UPDATES_URL] = b'{"value": []}'
    res = msrc.sync(tmp_path, opener=FakeOpener(routes), now_fn=lambda: NOW)
    assert res["ok"] is False and not (tmp_path / msrc.INDEX_REL).exists()
    routes[msrc.UPDATES_URL] = json.dumps({"value": [{"ID": "2020-Jan"}]}).encode()
    res = msrc.sync(tmp_path, opener=FakeOpener(routes), now_fn=lambda: NOW)
    assert res["ok"] is False and "window" in res["error"]


def test_load_index_rejects_wrong_schema(tmp_path):
    p = tmp_path / msrc.INDEX_REL
    p.parent.mkdir(parents=True)
    p.write_text('{"schema": "other", "products": {}, "cves": {}}', encoding="utf-8")
    assert msrc.load_index(tmp_path) is None
    p.write_text("not json", encoding="utf-8")
    assert msrc.load_index(tmp_path) is None
    assert msrc.load_index(tmp_path / "missing") is None


def test_catalog_keys_present():
    for k in (msrc.NOTE_OK, msrc.NOTE_SYNC_FAILED, msrc.NOTE_MISSING, msrc.NOTE_UNMAPPED,
              msrc.NOTE_NOT_WINDOWS, msrc.TITLE_KEY, msrc.REMEDIATION_KEY):
        assert k in i18n.CATALOG

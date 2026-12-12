# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests from the 2026-12-04 LIVE feed UAT (MSRC CVRF, OSV.dev, endoflife.date).

The live run found two defects:

* ``feed_fetch.iter_zip_json`` refused the real ``Ubuntu/all.zip`` (about 9.0 GiB uncompressed in
  ~78k members, largest member ~5.7 MiB): the old 4 GiB total / 5 MiB member caps were below the
  real archive, so Ubuntu hosts could never be matched.
* ``data/vuln-match/msrc-windows-products.json`` had no row for Windows 11 26H2 (build 26300) or
  26H1 (build 28000), which MSRC lists (the x64 26H1 name uses a lower-case "version"), so those
  hosts were reported as no_data.

Every document below is a small SYNTHETIC excerpt shaped like the live data (field names, value
types and quirks); no downloaded content is stored in the repository. CVE/KB/product ids are invented.
"""
import json
import zipfile
from pathlib import Path

import pytest

from axoltek.intel import eol
from axoltek.intel import feed_fetch as ff
from axoltek.intel import msrc
from axoltek.intel import osv
from axoltek.intel.feed_fetch import FeedError

MiB = 2 ** 20
GiB = 2 ** 30


# ----------------------------------------------------------------------------- MSRC CVRF v3 shape

def _cvrf():
    """Live 2026-Nov field shapes: int Type codes, ``{"Value"}`` texts, KB as digits in a Type 2
    Description, "Release Notes" Type 2 rows (no KB), Type 6 rows (KB article, not a vendor fix),
    Security Hotpatch Update rows, absent Supercedence, Linux-style FixedBuild values."""
    return {
        "DocumentTitle": {"Value": "Synthetic security updates"},
        "DocumentTracking": {"Identification": {"ID": {"Value": "2099-Nov"}, "Alias": {"Value": "2099-Nov"}}},
        "ProductTree": {"Branch": [], "FullProductName": [
            {"ProductID": "99001", "CPE": "cpe:2.3:o:example:x:-:*:*:*:*:*:*:*",
             "Value": "Windows 11 Version 26H2 for x64-based Systems"},
            {"ProductID": "99002", "Value": "Windows 11 version 26H1 for x64-based Systems"},
            {"ProductID": "99003", "Value": "Windows 11 Version 26H1 for ARM64-based Systems"},
            {"ProductID": "99004-1", "Value": "examplepkg 1.0 on Example Linux 3.0"},
        ]},
        "Vulnerability": [{
            "CVE": "CVE-2099-990001", "Ordinal": "1",
            "Title": {"Value": "Synthetic Example Component Elevation of Privilege Vulnerability"},
            "Threats": [
                {"Type": 0, "Description": {"Value": "Elevation of Privilege"}, "ProductID": ["99001"]},
                {"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["99001", "99002"]},
                {"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software "
                                                     "Release:Exploitation Detected"}},
            ],
            "CVSSScoreSets": [{"BaseScore": 7.8, "TemporalScore": 7.2, "Vector": "CVSS:3.1/AV:L",
                               "ProductID": ["99001"]}],
            "Remediations": [
                {"Type": 2, "SubType": "Security Update", "Description": {"Value": "5990301"},
                 "Supercedence": "5990201", "FixedBuild": "10.0.26300.9974", "ProductID": ["99001"]},
                {"Type": 2, "SubType": "Security Hotpatch Update", "Description": {"Value": "5990302"},
                 "Supercedence": "5990202", "FixedBuild": "10.0.26300.9911", "ProductID": ["99001"]},
                {"Type": 2, "SubType": "Security Update", "Description": {"Value": "5990303"},
                 "FixedBuild": "10.0.28000.3501", "ProductID": ["99002", "99003"]},
                {"Type": 2, "SubType": "Security Update", "Description": {"Value": "Release Notes"},
                 "FixedBuild": "0:1.0-2.ex3", "ProductID": ["99004-1"]},
                {"Type": 3, "SubType": "Release Notes", "URL": "https://example.invalid/notes",
                 "ProductID": ["99004-1"]},
                {"Type": 6, "Description": {"Value": "5990399"}, "ProductID": ["99001"]},
            ],
        }],
    }


def test_cvrf_live_shape_parses():
    idx = msrc.build_index([_cvrf()], ["2099-Nov"], built="2099-11-30T00:00:00Z")
    assert idx["months"] == ["2099-Nov"]
    c = idx["cves"]["CVE-2099-990001"]
    assert c["severity"] == "Important" and c["exploited"] is True and c["cvss"] == 7.8
    by = {(f["pid"], f["kb"]): f for f in c["fixes"]}
    # Type 2 rows with a KB only; "Release Notes" (no KB) and Type 6 (KB article) are not fixes.
    assert set(by) == {("99001", "5990301"), ("99001", "5990302"), ("99002", "5990303"), ("99003", "5990303")}
    assert by[("99001", "5990301")]["fixedBuild"] == "10.0.26300.9974"
    assert by[("99001", "5990301")]["supersedes"] == "5990201"
    assert by[("99002", "5990303")]["supersedes"] is None  # Supercedence key absent in the live data


def _win(build, ubr, arch="AMD64", hotfixes=()):
    return {"ip": "192.0.2.40", "hotfixes": list(hotfixes),
            "os": {"family": "windows", "id": "windows",
                   "win": {"product_name": "Windows 10 Pro", "current_build": build, "ubr": ubr,
                           "installation_type": "Client", "arch": arch}}}


@pytest.mark.parametrize("build,arch,pid", [(26300, "AMD64", "99001"), (28000, "AMD64", "99002"),
                                            (28000, "ARM64", "99003")])
def test_win11_26h2_and_26h1_map_to_msrc_products(build, arch, pid):
    idx = msrc.build_index([_cvrf()], ["2099-Nov"], built="2099-11-30T00:00:00Z")
    assert msrc.map_host_products(_win(build, 1, arch), idx) == [pid]


def test_win11_26h2_build_and_hotpatch_decisions():
    idx = msrc.build_index([_cvrf()], ["2099-Nov"], built="2099-11-30T00:00:00Z")
    st = lambda h: msrc.evaluate_host(h, idx)["cves"]["CVE-2099-990001"]["status"]  # noqa: E731
    assert st(_win(26300, 9974)) == "patched"
    assert st(_win(26300, 100)) == "vulnerable"
    # On the hotpatch build (between the hotpatch and the cumulative fixed build) the KB decides.
    assert st(_win(26300, 9911, hotfixes=["KB5990302"])) == "patched"
    assert st(_win(26300, 9911)) == "unknown"


def test_product_map_covers_every_supported_win11_release_in_eol_map():
    """Every Windows 11 build the end-of-life map knows must also be mappable to MSRC (or the two data
    files have drifted apart, which is how 26H1/26H2 went missing)."""
    pm = msrc.load_product_map()
    em = eol.load_eol_map()
    msrc_builds = {r["build"] for r in pm["client"]}
    win11_min = int(em["windows"]["client_major_min_build"]["11"])
    retired = {22000, 22621}  # out of servicing: MSRC no longer lists them (no_data is honest)
    for b in em["windows"]["client_release_by_build"]:
        if int(b) >= win11_min and int(b) not in retired:
            assert int(b) in msrc_builds, f"build {b} is in eol-map.json but not msrc-windows-products.json"


# ----------------------------------------------------------------------------- OSV zip caps

def test_osv_zip_caps_fit_the_measured_live_archives():
    # Measured 2026-12-04: Ubuntu/all.zip ~9.0 GiB uncompressed, 78,326 members, max member ~5.7 MiB,
    # max ratio ~40. Keep generous headroom for growth.
    assert ff.OSV_ZIP_MAX_TOTAL_BYTES >= 4 * 9 * GiB
    assert ff.OSV_ZIP_MAX_MEMBER_BYTES >= 4 * 6 * MiB
    assert ff.OSV_ZIP_MAX_MEMBERS >= 4 * 78_326
    assert 40 < ff.OSV_ZIP_MAX_RATIO <= 100  # the zip-bomb guard stays tight


def _zip(path: Path, members, compression=zipfile.ZIP_STORED):
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        for name, obj in members:
            zf.writestr(name, obj if isinstance(obj, (bytes, str)) else json.dumps(obj))
    return path


def _ubuntu_record(rid="UBUNTU-CVE-2099-0001", pad=0):
    """Shape of a live UBUNTU-CVE record: CVSS_V4 + Ubuntu priority severities, an unfixed entry with
    ``introduced: 0`` and an enumerated ``versions`` list, a Pro entry, a FIPS stream entry and the
    ``binaries`` list under ecosystem_specific."""
    return {
        "id": rid, "aliases": [], "upstream": ["CVE-2099-0001"], "modified": "2099-01-01T00:00:00Z",
        "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:H/SA:N"},
                     {"type": "Ubuntu", "score": "medium"}],
        "details": "x" * pad,
        "affected": [
            {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "examplesrc"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
             "versions": ["1.0-1", "1.0-1ubuntu1"],
             "ecosystem_specific": {"binaries": [{"binary_name": "libexample1", "binary_version": "1.0-1ubuntu1"}]}},
            {"package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": "othersrc"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0-1ubuntu0.1+esm1"}]}],
             "ecosystem_specific": {"availability": "Available with Ubuntu Pro"}},
            {"package": {"ecosystem": "Ubuntu:Pro:FIPS-updates:24.04:LTS", "name": "fipsonly"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0-1fips1"}]}]},
        ],
    }


def test_osv_member_over_old_5mib_cap_is_read(tmp_path):
    big = _ubuntu_record(pad=6 * MiB)  # stored, so ratio ~1; above the old 5 MiB member cap
    z = _zip(tmp_path / "all.zip", [("UBUNTU-CVE-2099-0001.json", big)])
    out = list(ff.iter_zip_json(z))
    assert len(out) == 1 and out[0][1]["id"] == "UBUNTU-CVE-2099-0001"
    ff.validate_osv_zip(z)


def test_osv_validator_stops_at_first_valid_record(tmp_path, monkeypatch):
    z = _zip(tmp_path / "all.zip", [(f"R-{i}.json", _ubuntu_record(f"UBUNTU-CVE-2099-{i:04d}"))
                                    for i in range(5)])
    yielded = []
    real = ff.iter_zip_json

    def counting(path, **kw):
        for item in real(path, **kw):
            yielded.append(item[0])
            yield item

    monkeypatch.setattr(ff, "iter_zip_json", counting)
    ff.validate_osv_zip(z)
    assert yielded == ["R-0.json"]


def test_osv_validator_still_checks_every_member_name(tmp_path):
    # The early stop must not skip the central-directory checks of later members.
    z = _zip(tmp_path / "all.zip", [("R-0.json", _ubuntu_record()), ("../evil.json", _ubuntu_record())])
    with pytest.raises(FeedError, match="name refused"):
        ff.validate_osv_zip(z)


def test_ubuntu_live_record_shape_indexes_and_evaluates():
    idx = osv.build_index([_ubuntu_record()], "Ubuntu:24.04:LTS")
    assert set(idx["packages"]) == {"examplesrc", "othersrc"}  # FIPS stream is a different ecosystem
    e = idx["packages"]["examplesrc"][0]
    assert e["cves"] == ["CVE-2099-0001"] and e["severity"] == "Medium" and "pro" not in e
    assert idx["packages"]["othersrc"][0]["pro"] is True
    assert idx["binaries"] == {"libexample1": ["examplesrc"]}
    # introduced 0 with no closing event = affected, no vendor fix yet (owner decision 7).
    assert osv.affected("1.0-1ubuntu1", e, "Ubuntu:24.04:LTS") is True


# ----------------------------------------------------------------------------- endoflife.date v1

def test_eol_v1_release_shape_normalises():
    rel = {"name": "11-26h2-w", "codename": None, "label": "11 26H2 (W)", "releaseDate": "2099-09-29",
           "isLts": False, "ltsFrom": None, "isEoas": False, "eoasFrom": "2101-10-10", "isEol": False,
           "eolFrom": "2101-10-10", "isEoes": None, "eoesFrom": None, "isMaintained": True,
           "latest": {"name": "10.0.26300", "date": "2099-11-11", "link": None}, "custom": None}
    product = {"schema_version": "1.2.1", "result": {"name": "windows", "aliases": [], "label": "Windows",
                                                     "category": "os", "tags": [], "releases": [rel]}}
    out = eol.normalise_releases(product)
    assert out == [{"cycle": "11-26h2-w", "eol": "2101-10-10", "support": "2101-10-10",
                    "extendedSupport": None, "lts": False, "latest": "10.0.26300", "releaseDate": "2099-09-29"}]


def test_eol_validator_accepts_v1_product_and_full(tmp_path):
    rel = {"name": "12", "isEol": False, "eolFrom": "2099-06-30"}
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"schema_version": "1.2.1", "result": {"name": "debian", "releases": [rel]}}))
    ff.validate_eol(p)
    f = tmp_path / "f.json"
    f.write_text(json.dumps({"schema_version": "1.2.1", "total": 1,
                             "result": [{"name": "debian", "releases": [rel]}]}))
    ff.validate_eol(f)

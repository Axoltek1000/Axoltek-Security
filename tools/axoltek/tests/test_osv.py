# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/osv: ecosystem mapping, release-filtered index, range evaluation, kernel handling,
no-fix grouping (owner decision 7) and the bulk sync.

Offline only: OSV zips are built in memory from the SYNTHETIC records in
fixtures/vulncontent/osv/records.json and served by a fake opener. No vendor data, no network.
"""
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.intel import feed_fetch as ff
from axoltek.intel import osv

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vulncontent" / "osv" / "records.json"
NOW = datetime(2099, 3, 1, 12, 0, 0, tzinfo=timezone.utc)


def _now():
    return NOW


def records():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["records"]


def make_zip(recs) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r in recs:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
    return buf.getvalue()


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
    def __init__(self, bodies):
        self.bodies = bodies  # url -> bytes or Exception
        self.requests = []

    def __call__(self, req, timeout=None):
        url = req.full_url
        self.requests.append(url)
        body = self.bodies.get(url)
        if body is None:
            return FakeResp(b"", url, code=404)
        if isinstance(body, Exception):
            raise body
        return FakeResp(body, url)


def idx(eco):
    return osv.build_index(records(), eco, now_fn=_now)


def pkg(name, version, origin="dpkg", source=None, **kw):
    d = {"name": name, "source_name": source if source is not None else name, "version": version,
         "source_version": None, "arch": None, "epoch": None, "release": None, "origin": origin,
         "publisher": None}
    d.update(kw)
    return d


def host(eco, packages, kernel=None, **osextra):
    os_block = {"family": "linux", "osv_ecosystem": eco, "kernel_running": kernel}
    os_block.update(osextra)
    return {"ip": "192.0.2.10", "collector": "ssh", "os": os_block, "packages": packages}


# ----------------------------------------------------------------------------- naming / mapping

@pytest.mark.parametrize("osr,expected", [
    ({"ID": "debian", "VERSION_ID": "12"}, "Debian:12"),
    ({"id": "debian", "version_id": "11"}, "Debian:11"),
    ({"ID": "ubuntu", "VERSION_ID": "22.04", "VERSION": "22.04.4 LTS (Jammy Jellyfish)"}, "Ubuntu:22.04:LTS"),
    ({"ID": "ubuntu", "VERSION_ID": "24.04"}, "Ubuntu:24.04:LTS"),
    ({"ID": "ubuntu", "VERSION_ID": "23.10"}, "Ubuntu:23.10"),
    ({"ID": "almalinux", "VERSION_ID": "9.4"}, "AlmaLinux:9"),
    ({"ID": "rocky", "VERSION_ID": "9.3"}, "Rocky Linux:9"),
    ({"ID": "alpine", "VERSION_ID": "3.19.1"}, "Alpine:v3.19"),
    ({"ID": "rhel", "VERSION_ID": "9.4"}, "Red Hat:enterprise_linux:9"),
    ({"ID": "sles", "VERSION_ID": "15.5", "PRETTY_NAME": "SUSE Linux Enterprise Server 15 SP5"},
     "SUSE:Linux Enterprise Server 15 SP5"),
    ({"ID": "opensuse-leap", "VERSION_ID": "15.5"}, "openSUSE:Leap 15.5"),
    ({"ID": "arch"}, None),
    ({"ID": "debian"}, None),          # testing/sid without VERSION_ID: not covered
    ({"ID": "alpine", "VERSION_ID": "edge"}, None),
    ({}, None),
    ("not a dict", None),
])
def test_ecosystem_from_os_release(osr, expected):
    assert osv.ecosystem_from_os_release(osr) == expected


def test_supported_ecosystems_match_verified_names():
    # Names as published in OSV ecosystems.txt (verified 2026-11-28).
    assert set(osv.SUPPORTED_ECOSYSTEMS) == {"AlmaLinux", "Alpine", "Debian", "Red Hat", "Rocky Linux",
                                             "SUSE", "Ubuntu", "openSUSE"}
    assert osv.is_supported("Debian:12")
    assert osv.is_supported("Rocky Linux:9")
    assert not osv.is_supported("Debian")          # unscoped: no release filter possible
    assert not osv.is_supported("Arch:rolling")
    assert not osv.is_supported("Debian:12/../x")
    assert not osv.is_supported(None)


def test_slug_and_url():
    assert osv.ecosystem_slug("Ubuntu:22.04:LTS") == "ubuntu-22.04-lts"
    assert osv.ecosystem_slug("Rocky Linux:9") == "rocky-linux-9"
    assert osv.ecosystem_slug("Alpine:v3.19") == "alpine-v3.19"
    assert osv.ecosystem_slug("Red Hat:enterprise_linux:9") == "red-hat-enterprise-linux-9"
    with pytest.raises(ValueError):
        osv.ecosystem_slug("../..")
    assert osv.zip_url("Rocky Linux") == "https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip"
    assert osv.ubuntu_pro_ecosystem("Ubuntu:22.04:LTS") == "Ubuntu:Pro:22.04:LTS"
    assert osv.ubuntu_pro_ecosystem("Debian:12") is None


# ----------------------------------------------------------------------------- index

def test_index_filters_release_and_extracts_cves():
    ix = idx("Debian:12")
    assert ix["schema"] == "axoltek.osv-index/1"
    assert ix["ecosystem"] == "Debian:12"
    assert ix["built"] == "2099-03-01T12:00:00Z"
    ossl = ix["packages"]["openssl"]
    ids = sorted(e["id"] for e in ossl)
    # Debian:11 range dropped, withdrawn DSA-9003-1 dropped, unscoped "Debian" record dropped.
    assert ids == ["DEBIAN-CVE-2099-1003", "DSA-9001-1"]
    dsa = next(e for e in ossl if e["id"] == "DSA-9001-1")
    assert dsa["cves"] == ["CVE-2099-1001", "CVE-2099-1002"]
    assert dsa["ranges"] == [{"introduced": "0", "fixed": "3.0.11-1~deb12u2"}]
    assert dsa["cvss"] == 9.8 and dsa["severity"] == "Critical"
    unfixed = next(e for e in ossl if e["id"] == "DEBIAN-CVE-2099-1003")
    assert unfixed["cves"] == ["CVE-2099-1003"]          # from "upstream"
    assert unfixed["ranges"] == [{"introduced": "0"}]
    assert unfixed["severity"] == "High"
    zl = ix["packages"]["zlib"][0]
    assert zl["cves"] == ["CVE-2099-3001"]                # from "related"; non-CVE ids ignored
    assert zl["ranges"] == [{"introduced": "0", "last_affected": "1:1.2.13.dfsg-1"}]
    assert ix["packages"]["bash"][0]["versions"] == ["5.2.15-2"]
    assert ix["packages"]["linux"][0]["severity"] == "High"
    assert "curl" not in ix["packages"] and "busybox" not in ix["packages"]


def test_index_ubuntu_pro_folded_and_binaries():
    ix = idx("Ubuntu:22.04:LTS")
    curl = ix["packages"]["curl"]
    pro = [e for e in curl if e.get("pro")]
    assert len(pro) == 1 and pro[0]["ranges"] == [{"introduced": "0", "fixed": "7.81.0-1ubuntu1.16+esm1"}]
    assert ix["binaries"] == {"libcurl4": ["curl"]}
    usn = next(e for e in curl if e["id"] == "USN-9001-1")
    assert usn["severity"] == "Medium"


def test_index_alpine_and_redhat_family():
    al = idx("Alpine:v3.19")
    assert al["packages"]["busybox"][0]["ranges"][0]["fixed"] == "1.36.1-r16"
    rh = idx("Red Hat:enterprise_linux:9")
    assert rh["packages"]["openssl-libs"][0]["ranges"][0]["fixed"] == "1:3.0.7-28.el9_4"
    assert rh["records"] == 1


def test_index_ignores_garbage_records():
    ix = osv.build_index([None, 5, {"id": 3}, {"id": "X", "affected": "no"},
                          {"id": "Y", "affected": [{"package": {"ecosystem": "Debian:12", "name": ""}}]}],
                         "Debian:12", now_fn=_now)
    assert ix["packages"] == {} and ix["records"] == 0


def test_range_events_pairing():
    rec = {"id": "T-1", "affected": [{"package": {"ecosystem": "Debian:12", "name": "p"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0-1"}, {"fixed": "1.2-1"},
                                         {"introduced": "2.0-1"}, {"fixed": "2.1-1"},
                                         {"introduced": "3.0-1"}]},
        {"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]}]}
    e = osv.build_index([rec], "Debian:12")["packages"]["p"][0]
    assert e["ranges"] == [{"introduced": "1.0-1", "fixed": "1.2-1"},
                           {"introduced": "2.0-1", "fixed": "2.1-1"},
                           {"introduced": "3.0-1"}]
    eco = "Debian:12"
    assert osv.affected("0.9-1", e, eco) is False
    assert osv.affected("1.1-1", e, eco) is True
    assert osv.affected("1.2-1", e, eco) is False
    assert osv.affected("2.0-1", e, eco) is True
    assert osv.affected("2.5-1", e, eco) is False
    assert osv.affected("3.5-1", e, eco) is True


# ----------------------------------------------------------------------------- affected()

def test_affected_basic_semantics():
    eco = "Debian:12"
    fixed = {"ranges": [{"introduced": "0", "fixed": "3.0.11-1~deb12u2"}], "versions": []}
    assert osv.affected("3.0.11-1~deb12u1", fixed, eco) is True
    assert osv.affected("3.0.11-1~deb12u2", fixed, eco) is False
    assert osv.affected("3.0.11-1", fixed, eco) is False          # ~ sorts before end of string
    last = {"ranges": [{"introduced": "0", "last_affected": "1:1.2.13.dfsg-1"}], "versions": []}
    assert osv.affected("1:1.2.13.dfsg-1", last, eco) is True
    assert osv.affected("1:1.2.13.dfsg-1+b1", last, eco) is False
    assert osv.affected("1.3-1", last, eco) is True               # epoch 0 < epoch 1
    vers = {"ranges": [], "versions": ["5.2.15-2"]}
    assert osv.affected("5.2.15-2", vers, eco) is True
    assert osv.affected("5.2.15-3", vers, eco) is False
    open_ = {"ranges": [{"introduced": "0"}], "versions": []}
    assert osv.affected("1-1", open_, eco) is True


def test_affected_unknowns_never_rule_out():
    entry = {"ranges": [{"introduced": "0", "fixed": "1.2-1"}], "versions": []}
    assert osv.affected("1.0-1", entry, "Arch:rolling") is None           # unknown ecosystem
    assert osv.affected("@@ bad", entry, "Debian:12") is None             # unparseable installed
    bad = {"ranges": [{"introduced": "0", "fixed": "@@ bad"}], "versions": []}
    assert osv.affected("1.0-1", bad, "Debian:12") is None
    assert osv.affected("1.0-1", {"ranges": [], "versions": []}, "Debian:12") is None
    # one interval says affected even though another is unparseable -> affected
    mixed = {"ranges": [{"introduced": "@@ bad", "fixed": "9-1"}, {"introduced": "0", "fixed": "2-1"}], "versions": []}
    assert osv.affected("1-1", mixed, "Debian:12") is True


def test_affected_rpm_and_apk_comparators():
    rpm_e = {"ranges": [{"introduced": "0", "fixed": "1:3.0.7-28.el9_4"}], "versions": []}
    assert osv.affected("1:3.0.7-27.el9", rpm_e, "Red Hat:enterprise_linux:9") is True
    assert osv.affected("1:3.0.7-28.el9_4", rpm_e, "Red Hat:enterprise_linux:9") is False
    assert osv.affected("3.0.9-1.el9", rpm_e, "Red Hat:enterprise_linux:9") is True   # epoch 0 < 1
    apk_e = {"ranges": [{"introduced": "0", "fixed": "1.36.1-r16"}], "versions": []}
    assert osv.affected("1.36.1-r15", apk_e, "Alpine:v3.19") is True
    assert osv.affected("1.36.1-r16", apk_e, "Alpine:v3.19") is False


# ----------------------------------------------------------------------------- host evaluation

def test_debian_host_vulnerable_patched_unknown_and_no_fix():
    h = host("Debian:12", [
        pkg("openssl", "3.0.11-1~deb12u1"),
        pkg("libssl3", "3.0.11-1~deb12u1", source="openssl"),
        pkg("zlib1g", "1:1.2.13.dfsg-1", source="zlib"),
        pkg("bash", "5.2.15-3"),
        pkg("pkgbad", "1.0-1"),
        pkg("unrelated", "1.0-1"),
        pkg("someapp", "1.0", origin="hkcu"),
    ])
    ev = osv.evaluate_host(h, idx("Debian:12"))
    assert ev["status"] == "ok" and ev["source"] == "osv:Debian:12"
    cves = ev["cves"]
    a = cves["CVE-2099-1001"]
    assert a["status"] == "vulnerable" and a["fixed"] == "3.0.11-1~deb12u2"
    assert a["authoritative"] is True and a["origin"] == "dpkg" and a["advisory"] == "DSA-9001-1"
    assert a["package"] == "openssl" and a["fix_available"] is True
    # unfixed (no vendor fix yet): still vulnerable, fixed None
    u = cves["CVE-2099-1003"]
    assert u["status"] == "vulnerable" and u["fixed"] is None and u["fix_available"] is False
    assert cves["CVE-2099-3001"]["status"] == "vulnerable"            # <= last_affected
    assert cves["CVE-2099-3002"]["status"] == "patched"               # not in versions list
    assert cves["CVE-2099-3002"]["authoritative"] is True
    bad = cves["CVE-2099-3003"]
    assert bad["status"] == "unknown" and bad["authoritative"] is False
    assert osv.NOTE_UNPARSEABLE in ev["note_keys"]
    assert "CVE-2099-2002" not in cves                                 # withdrawn
    assert "CVE-2099-3004" not in cves                                 # unscoped ecosystem
    # binaries of one source package are merged into one row per CVE
    ossl_rows = [r for r in ev["results"] if r["package"] == "openssl" and r["id"] == "CVE-2099-1001"]
    assert len(ossl_rows) == 1 and sorted(ossl_rows[0]["binaries"]) == ["libssl3", "openssl"]

    groups = {(g["package"], g["kind"]): g for g in ev["groups"]}
    fa = groups[("openssl", "fix_available")]
    assert fa["cves"] == ["CVE-2099-1001", "CVE-2099-1002"]
    assert fa["fixed_version"] == "3.0.11-1~deb12u2" and fa["severity"] == "Critical" and fa["count"] == 2
    nf = groups[("openssl", "no_fix")]
    assert nf["cves"] == ["CVE-2099-1003"] and nf["fixed_version"] is None and nf["severity"] == "High"
    assert ("zlib", "no_fix") in groups                                # last_affected without fix
    assert all(g["kind"] in ("fix_available", "no_fix") for g in ev["groups"])
    assert not any(g["package"] in ("bash", "pkgbad") for g in ev["groups"])
    assert osv.host_status(h, idx("Debian:12")) == cves


def test_unfixed_low_severity_still_grouped():
    """Owner decision 7: no KEV/CVSS threshold; an unfixed Low still yields a group."""
    rec = {"id": "DEBIAN-CVE-2099-7001", "aliases": ["CVE-2099-7001"], "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "tinylib"},
         "ecosystem_specific": {"urgency": "unimportant"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    ix = osv.build_index([rec], "Debian:12")
    ev = osv.evaluate_host(host("Debian:12", [pkg("tinylib", "1.0-1")]), ix)
    assert [(g["package"], g["kind"], g["severity"]) for g in ev["groups"]] == [("tinylib", "no_fix", "Low")]


def test_unknown_ecosystem_and_missing_index_never_rule_out():
    h = host(None, [pkg("openssl", "1-1")], id="arch")
    ev = osv.evaluate_host(h, idx("Debian:12"))
    assert ev["status"] == "unknown" and ev["cves"] == {} and ev["groups"] == []
    assert ev["note_keys"] == [osv.NOTE_UNKNOWN_ECOSYSTEM]
    ev2 = osv.evaluate_host(host("Debian:12", [pkg("openssl", "1-1")]), None)
    assert ev2["status"] == "no_data" and ev2["note_keys"] == [osv.NOTE_MISSING]
    ev3 = osv.evaluate_host(host("Debian:11", [pkg("openssl", "1-1")]), idx("Debian:12"))
    assert ev3["status"] == "no_data" and ev3["note_keys"] == [osv.NOTE_INDEX_MISMATCH]


def test_ecosystem_derived_from_os_block_when_missing():
    h = host(None, [pkg("openssl", "3.0.11-1~deb12u1")], id="debian", version_id="12")
    ev = osv.evaluate_host(h, idx("Debian:12"))
    assert ev["ecosystem"] == "Debian:12" and ev["cves"]["CVE-2099-1001"]["status"] == "vulnerable"


def test_ubuntu_binary_mapping_and_esm():
    ix = idx("Ubuntu:22.04:LTS")
    # libcurl4 with no source_name: found through the advisory binary list
    plain = host("Ubuntu:22.04:LTS", [pkg("libcurl4", "7.81.0-1ubuntu1.15", source="")])
    ev = osv.evaluate_host(plain, ix)
    assert ev["cves"]["CVE-2099-4001"]["status"] == "vulnerable"
    assert ev["cves"]["CVE-2099-4001"]["package"] == "curl"
    # non-ESM host: base record says no fix -> vulnerable, no_fix
    assert ev["cves"]["CVE-2099-4002"]["status"] == "vulnerable"
    assert ev["cves"]["CVE-2099-4002"]["fixed"] is None
    # ESM host (+esm versions installed): Pro record decides -> patched
    esm = host("Ubuntu:22.04:LTS", [pkg("curl", "7.81.0-1ubuntu1.16+esm1")])
    ev2 = osv.evaluate_host(esm, ix)
    assert ev2["cves"]["CVE-2099-4002"]["status"] == "patched"
    assert ev2["cves"]["CVE-2099-4001"]["status"] == "patched"
    esm_old = host("Ubuntu:22.04:LTS", [pkg("curl", "7.81.0-1ubuntu1.15"), pkg("other", "1.0+esm1")])
    r = [x for x in osv.evaluate_host(esm_old, ix)["results"] if x["id"] == "CVE-2099-4002"][0]
    assert r["status"] == "vulnerable" and r["fixed"] == "7.81.0-1ubuntu1.16+esm1"
    assert r["fix_channel"] == "ubuntu-pro"


def test_alpine_and_rpm_hosts():
    ev = osv.evaluate_host(host("Alpine:v3.19", [pkg("busybox", "1.36.1-r15", origin="apk")]), idx("Alpine:v3.19"))
    assert ev["cves"]["CVE-2099-5001"]["status"] == "vulnerable"
    assert ev["cves"]["CVE-2099-5001"]["fixed"] == "1.36.1-r16"
    # RPM: binary name openssl-libs matches the Red Hat record; epoch/release assembled from fields
    rh = host("Red Hat:enterprise_linux:9", [pkg("openssl-libs", "3.0.7", origin="rpm", source="openssl",
                                                 epoch="1", release="27.el9")])
    ev2 = osv.evaluate_host(rh, idx("Red Hat:enterprise_linux:9"))
    assert ev2["cves"]["CVE-2099-6002"]["status"] == "vulnerable"
    assert ev2["cves"]["CVE-2099-6002"]["installed"] == "1:3.0.7-27.el9"
    al = host("AlmaLinux:9", [pkg("openssh-server", "8.7p1-38.el9_4.4", origin="rpm", source="openssh")])
    assert osv.evaluate_host(al, idx("AlmaLinux:9"))["cves"]["CVE-2099-6001"]["status"] == "patched"


# ----------------------------------------------------------------------------- kernel

def _kernel_host(running):
    return host("Debian:12", [
        pkg("linux-image-6.1.0-18-amd64", "6.1.76-1", source="linux-signed-amd64"),
        pkg("linux-image-6.1.0-21-amd64", "6.1.90-1", source="linux-signed-amd64"),
        pkg("linux-image-amd64", "6.1.90-1", source="linux-signed-amd64"),     # metapackage
    ], kernel=running)


def test_kernel_running_old_is_vulnerable_with_reboot_pending():
    ev = osv.evaluate_host(_kernel_host("6.1.0-18-amd64"), idx("Debian:12"))
    k = ev["cves"]["CVE-2099-2001"]
    assert k["status"] == "vulnerable" and k["installed"] == "6.1.76-1" and k["fixed"] == "6.1.90-1"
    assert k["reboot_pending"] is True and k["package"] == "linux"
    assert ev["reboot_pending"] is True and osv.NOTE_REBOOT_PENDING in ev["note_keys"]
    g = [g for g in ev["groups"] if g["package"] == "linux"][0]
    assert g["kernel"] is True and g["reboot_pending"] is True and g["kind"] == "fix_available"


def test_kernel_running_new_is_patched_old_image_ignored():
    ev = osv.evaluate_host(_kernel_host("6.1.0-21-amd64"), idx("Debian:12"))
    k = ev["cves"]["CVE-2099-2001"]
    assert k["status"] == "patched" and k["installed"] == "6.1.90-1" and k["reboot_pending"] is False
    assert ev["groups"] == [] or all(g["package"] != "linux" for g in ev["groups"])


def test_kernel_running_unknown_uses_newest_and_notes_it():
    ev = osv.evaluate_host(_kernel_host(None), idx("Debian:12"))
    k = ev["cves"]["CVE-2099-2001"]
    # newest image (6.1.90-1) is not affected, but a guess never rules anything out
    assert k["status"] == "unknown" and k["authoritative"] is False and k["installed"] == "6.1.90-1"
    assert osv.NOTE_KERNEL_UNKNOWN in ev["note_keys"]
    # a guessed vulnerable kernel is reported, but not authoritatively
    old_only = host("Debian:12", [pkg("linux-image-6.1.0-18-amd64", "6.1.76-1", source="linux-signed-amd64")],
                    kernel="6.1.0-18-custom")
    k2 = osv.evaluate_host(old_only, idx("Debian:12"))["cves"]["CVE-2099-2001"]
    assert k2["status"] == "vulnerable" and k2["authoritative"] is False


def test_kernel_family_old_headers_do_not_override_running_patched_kernel():
    h = host("Debian:12", [
        pkg("linux-image-6.1.0-21-amd64", "6.1.94-1", source="linux-signed-amd64"),
        pkg("linux-image-6.1.0-18-amd64", "6.1.76-1", source="linux-signed-amd64"),
        pkg("linux-headers-6.1.0-18-amd64", "6.1.76-1", source="linux", source_version="6.1.76-1"),
        pkg("linux-headers-6.1.0-18-common", "6.1.76-1", source="linux", source_version="6.1.76-1"),
        pkg("linux-kbuild-6.1", "6.1.76-1", source="linux"),
    ], kernel="6.1.0-21-amd64")
    ev = osv.evaluate_host(h, idx("Debian:12"))
    k = ev["cves"]["CVE-2099-2001"]
    assert k["status"] == "patched" and k["installed"] == "6.1.94-1" and k["reboot_pending"] is False
    assert ev["reboot_pending"] is False
    rows = [r for r in ev["results"] if r["id"] == "CVE-2099-2001"]
    assert len(rows) == 1 and rows[0]["binaries"] == ["linux-image-6.1.0-21-amd64"]


def test_kernel_family_running_old_with_new_modules_is_reboot_pending():
    h = host("Debian:12", [
        pkg("linux-image-6.1.0-18-amd64", "6.1.76-1", source="linux-signed-amd64"),
        pkg("linux-headers-6.1.0-21-amd64", "6.1.94-1", source="linux"),
    ], kernel="6.1.0-18-amd64")
    ev = osv.evaluate_host(h, idx("Debian:12"))
    k = ev["cves"]["CVE-2099-2001"]
    assert k["status"] == "vulnerable" and k["installed"] == "6.1.76-1" and k["reboot_pending"] is True
    assert osv.NOTE_REBOOT_PENDING in ev["note_keys"]


def test_kernel_family_rpm_modules_follow_running_kernel():
    rec = {"id": "ALSA-2099:0001", "aliases": ["CVE-2099-8101"], "affected": [
        {"package": {"ecosystem": "AlmaLinux:9", "name": "kernel"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.14.0-427.el9"}]}]}]}
    ix = osv.build_index([rec], "AlmaLinux:9")
    new_running = host("AlmaLinux:9", [
        pkg("kernel-core", "5.14.0", origin="rpm", source="kernel", release="427.el9"),
        pkg("kernel-core", "5.14.0", origin="rpm", source="kernel", release="362.el9"),
        pkg("kernel-modules", "5.14.0", origin="rpm", source="kernel", release="362.el9"),
        pkg("kernel-headers", "5.14.0", origin="rpm", source="kernel", release="362.el9"),
    ], kernel="5.14.0-427.el9.x86_64")
    k = osv.evaluate_host(new_running, ix)["cves"]["CVE-2099-8101"]
    assert k["status"] == "patched" and k["installed"] == "5.14.0-427.el9"
    old_running = host("AlmaLinux:9", [
        pkg("kernel-core", "5.14.0", origin="rpm", source="kernel", release="362.el9"),
        pkg("kernel-modules", "5.14.0", origin="rpm", source="kernel", release="427.el9"),
    ], kernel="5.14.0-362.el9.x86_64")
    k2 = osv.evaluate_host(old_running, ix)["cves"]["CVE-2099-8101"]
    assert k2["status"] == "vulnerable" and k2["reboot_pending"] is True


def _ubuntu_kernel_index():
    recs = [
        {"id": "UBUNTU-CVE-2099-8201", "upstream": ["CVE-2099-8201"], "affected": [
            {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "linux"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.15.0-100.110"}]}]}]},
        {"id": "UBUNTU-CVE-2099-8202", "upstream": ["CVE-2099-8202"], "affected": [
            {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "linux-hwe-6.5"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.5.0-30.30~22.04.1"}]}]}]},
    ]
    return osv.build_index(recs, "Ubuntu:22.04:LTS")


def test_ubuntu_hwe_kernel_maps_to_its_own_source():
    ix = _ubuntu_kernel_index()
    h = host("Ubuntu:22.04:LTS", [
        pkg("linux-image-6.5.0-14-generic", "6.5.0-14.14~22.04.1", source="linux-signed-hwe-6.5"),
        pkg("linux-modules-6.5.0-14-generic", "6.5.0-14.14~22.04.1", source="linux-hwe-6.5"),
        pkg("linux-headers-6.5.0-14-generic", "6.5.0-14.14~22.04.1", source="linux-hwe-6.5"),
    ], kernel="6.5.0-14-generic")
    ev = osv.evaluate_host(h, ix)
    k = ev["cves"]["CVE-2099-8202"]
    assert k["status"] == "vulnerable" and k["package"] == "linux-hwe-6.5"
    assert k["installed"] == "6.5.0-14.14~22.04.1" and k["fixed"] == "6.5.0-30.30~22.04.1"
    # never compared against the generic 5.15 'linux' ranges
    assert "CVE-2099-8201" not in ev["cves"]
    assert osv._lookup_keys({"origin": "dpkg", "name": "x", "source_name": "linux-signed-hwe-6.5"}, ix) == ["linux-hwe-6.5"]
    assert osv._lookup_keys({"origin": "dpkg", "name": "x", "source_name": "linux-signed"}, ix) == ["linux"]
    assert osv._lookup_keys({"origin": "dpkg", "name": "x", "source_name": "linux-signed-aws"}, ix) == []
    deb = idx("Debian:12")
    assert osv._lookup_keys({"origin": "dpkg", "name": "x", "source_name": "linux-signed-arm64"}, deb) == ["linux"]


# ----------------------------------------------------------------------------- source versions

def _lvm2_index():
    rec = {"id": "DSA-9801-1", "aliases": ["CVE-2099-8301"], "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "lvm2"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.03.16-3"}]}]}]}
    return osv.build_index([rec], "Debian:12")


def test_dpkg_binary_matched_by_source_uses_source_version():
    h = host("Debian:12", [pkg("dmsetup", "2:1.02.185-2", source="lvm2", source_version="2.03.16-2")])
    k = osv.evaluate_host(h, _lvm2_index())["cves"]["CVE-2099-8301"]
    assert k["status"] == "vulnerable" and k["installed"] == "2.03.16-2" and k["fixed"] == "2.03.16-3"
    h2 = host("Debian:12", [pkg("dmsetup", "2:1.02.185-3", source="lvm2", source_version="2.03.16-3")])
    assert osv.evaluate_host(h2, _lvm2_index())["cves"]["CVE-2099-8301"]["status"] == "patched"


def test_dpkg_binary_matched_via_binaries_map_keeps_binary_version():
    ix = idx("Ubuntu:22.04:LTS")
    h = host("Ubuntu:22.04:LTS", [pkg("libcurl4", "7.81.0-1ubuntu1.15", source="",
                                      source_version="9.9.9-9")])
    k = osv.evaluate_host(h, ix)["cves"]["CVE-2099-4001"]
    assert k["status"] == "vulnerable" and k["installed"] == "7.81.0-1ubuntu1.15"


# ----------------------------------------------------------------------------- ecosystem names

def test_normalize_suse_names_from_pretty_name():
    assert osv.normalize_ecosystem("SUSE:SUSE Linux Enterprise Server 15 SP5") == "SUSE:Linux Enterprise Server 15 SP5"
    assert osv.normalize_ecosystem("openSUSE:openSUSE Leap 15.5") == "openSUSE:Leap 15.5"
    assert osv.normalize_ecosystem("Debian:12") == "Debian:12"
    assert osv.normalize_ecosystem(None) is None
    h = host("SUSE:SUSE Linux Enterprise Server 15 SP5", [], id="sles", version_id="15.5")
    assert osv._host_ecosystem(h) == "SUSE:Linux Enterprise Server 15 SP5"
    # os-release fields win over a stored value
    h2 = host("Debian:11", [], id="debian", version_id="12")
    assert osv._host_ecosystem(h2) == "Debian:12"


def test_empty_index_is_no_data_not_clean():
    empty = osv.build_index([], "Debian:12", now_fn=_now)
    ev = osv.evaluate_host(host("Debian:12", [pkg("openssl", "1-1")]), empty)
    assert ev["status"] == "no_data" and ev["note_keys"] == [osv.NOTE_MISSING] and ev["cves"] == {}


def test_sync_normalises_names_and_rejects_empty_releases(tmp_path):
    suse = {"id": "SUSE-SU-2099:0001-1", "aliases": ["CVE-2099-8401"], "affected": [
        {"package": {"ecosystem": "SUSE:Linux Enterprise Server 15 SP5", "name": "openssl-3"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.8-150500.5.20.1"}]}]}]}
    urls = {osv.zip_url("SUSE"): make_zip([suse]), osv.zip_url("Debian"): make_zip(records())}
    res = osv.sync(tmp_path, ["SUSE:SUSE Linux Enterprise Server 15 SP5", "Debian:10"],
                   opener=FakeOpener(urls), now_fn=_now, rate_limit_s=0)
    s = res["ecosystems"]["SUSE:SUSE Linux Enterprise Server 15 SP5"]
    assert s["ok"] is True and s["records"] == 1
    assert osv.load_index(tmp_path, "SUSE:Linux Enterprise Server 15 SP5") is not None
    d10 = res["ecosystems"]["Debian:10"]
    assert d10["ok"] is False and d10["note_key"] == osv.NOTE_SYNC_UNSUPPORTED and d10["records"] == 0
    assert osv.load_index(tmp_path, "Debian:10") is None
    assert "Debian:10" not in osv.load_manifest(tmp_path)["ecosystems"]
    assert res["ok"] is False


# ----------------------------------------------------------------------------- merging / ordering

def test_merge_known_fix_wins_over_no_fix_regardless_of_order():
    rec = {"id": "DSA-9901-1", "aliases": ["CVE-2099-8501"], "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "srcpkg"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2-1"},
                                                     {"introduced": "3-1"}]}]}]}
    ix = osv.build_index([rec], "Debian:12")
    a = pkg("bin-a", "1-1", source="srcpkg")      # affected, fix 2-1
    b = pkg("bin-b", "3.5-1", source="srcpkg")    # affected, no fix yet
    for order in ([a, b], [b, a]):
        ev = osv.evaluate_host(host("Debian:12", order), ix)
        r = ev["cves"]["CVE-2099-8501"]
        assert r["status"] == "vulnerable" and r["fixed"] == "2-1"
        assert [g["kind"] for g in ev["groups"]] == ["fix_available"]


def test_unsorted_events_are_sorted_before_pairing():
    rec = {"id": "T-2", "affected": [{"package": {"ecosystem": "Debian:12", "name": "p"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"fixed": "2.1-1"}, {"introduced": "2.0-1"},
                                         {"fixed": "1.2-1"}, {"introduced": "0"}]}]}]}
    e = osv.build_index([rec], "Debian:12")["packages"]["p"][0]
    assert e["ranges"] == [{"introduced": "0", "fixed": "1.2-1"}, {"introduced": "2.0-1", "fixed": "2.1-1"}]
    assert "unordered" not in e
    assert osv.affected("1.0-1", e, "Debian:12") is True
    assert osv.affected("2.0-5", e, "Debian:12") is True
    assert osv.affected("1.5-1", e, "Debian:12") is False


def test_repeated_introduced_inside_interval_is_ignored():
    # OSV evaluation: a later "introduced" while already affected changes nothing; it must
    # not leave the first interval open (that would flag patched hosts as unfixed).
    rec = {"id": "T-4", "affected": [{"package": {"ecosystem": "Debian:12", "name": "p"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0-1"}, {"introduced": "1.2-1"},
                                         {"fixed": "1.5-1"}]}]}]}
    e = osv.build_index([rec], "Debian:12")["packages"]["p"][0]
    assert e["ranges"] == [{"introduced": "1.0-1", "fixed": "1.5-1"}]
    assert osv.affected("2.0-1", e, "Debian:12") is False
    assert osv.affected("1.1-1", e, "Debian:12") is True
    assert osv.affected("0.9-1", e, "Debian:12") is False


def test_unparseable_event_marks_entry_unknown():
    rec = {"id": "T-3", "affected": [{"package": {"ecosystem": "Debian:12", "name": "p"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"fixed": "@@ bad"}, {"introduced": "0"}]}]}]}
    e = osv.build_index([rec], "Debian:12")["packages"]["p"][0]
    assert e["unordered"] is True
    assert osv.affected("1.0-1", e, "Debian:12") is None


def test_note_strings_have_no_placeholders():
    from axoltek import i18n
    for key in (osv.NOTE_MISSING, osv.NOTE_UNKNOWN_ECOSYSTEM, osv.NOTE_INDEX_MISMATCH, osv.NOTE_UNPARSEABLE,
                osv.NOTE_REBOOT_PENDING, osv.NOTE_KERNEL_UNKNOWN, osv.NOTE_SYNC_FAILED,
                osv.NOTE_SYNC_UNSUPPORTED, osv.NOTE_SYNC_OK):
        assert key in i18n.CATALOG and "{" not in i18n.CATALOG[key], key


def test_rpm_and_apk_running_kernel_detection():
    assert osv._is_running_kernel({"name": "kernel-core", "version": "5.14.0", "release": "362.8.1.el9_3",
                                   "origin": "rpm"}, "5.14.0-362.8.1.el9_3.x86_64")
    assert not osv._is_running_kernel({"name": "kernel-core", "version": "5.14.0", "release": "427.el9",
                                       "origin": "rpm"}, "5.14.0-362.8.1.el9_3.x86_64")
    assert osv._is_running_kernel({"name": "linux-lts", "version": "6.6.31-r0", "origin": "apk"}, "6.6.31-0-lts")
    assert not osv._is_running_kernel({"name": "linux-virt", "version": "6.6.31-r0", "origin": "apk"}, "6.6.31-0-lts")


# ----------------------------------------------------------------------------- sync

def _urls():
    return {"Debian": osv.zip_url("Debian"), "Ubuntu": osv.zip_url("Ubuntu")}


def test_sync_builds_indexes_manifest_and_deletes_zip(tmp_path):
    recs = records()
    opener = FakeOpener({_urls()["Debian"]: make_zip(recs), _urls()["Ubuntu"]: make_zip(recs)})
    res = osv.sync(tmp_path, ["Debian:12", "Debian:11", "Ubuntu:22.04:LTS", "Arch:rolling"],
                   opener=opener, now_fn=_now, rate_limit_s=0)
    # one download per base ecosystem, not per release
    assert sorted(opener.requests) == sorted([_urls()["Debian"], _urls()["Ubuntu"]])
    assert res["ecosystems"]["Debian:12"]["ok"] and res["ecosystems"]["Debian:11"]["ok"]
    assert res["ecosystems"]["Arch:rolling"] == {"ok": False, "note_key": osv.NOTE_SYNC_UNSUPPORTED,
                                                 "records": 0, "file": None, "error": "unsupported ecosystem"}
    assert res["ok"] is False
    d12 = osv.load_index(tmp_path, "Debian:12")
    assert d12 is not None and "openssl" in d12["packages"] and len(d12["zip_sha256"]) == 64
    d11 = osv.load_index(tmp_path, "Debian:11")
    assert list(d11["packages"]) == ["openssl"] and d11["records"] == 1
    man = osv.load_manifest(tmp_path)
    assert man["schema"] == "axoltek.osv-manifest/1"
    assert man["ecosystems"]["Debian:12"]["file"] == "debian-12.index.json"
    assert man["ecosystems"]["Ubuntu:22.04:LTS"]["fetched_at"] == "2099-03-01T12:00:00Z"
    assert not list((tmp_path / "osv").glob("*.zip"))
    assert not list((tmp_path / "osv").glob("*.tmp*"))


def test_sync_failure_keeps_existing_index(tmp_path):
    opener = FakeOpener({_urls()["Debian"]: make_zip(records())})
    assert osv.sync(tmp_path, ["Debian:12"], opener=opener, now_fn=_now, rate_limit_s=0)["ok"]
    before = (tmp_path / "osv" / "debian-12.index.json").read_bytes()
    # a zip with no valid OSV record fails validation; a 404 fails the download
    for body in (make_zip([{"id": "x"}]), None):
        bad = FakeOpener({_urls()["Debian"]: body} if body is not None else {})
        res = osv.sync(tmp_path, ["Debian:12"], opener=bad, now_fn=_now, rate_limit_s=0)
        assert res["ok"] is False
        assert res["ecosystems"]["Debian:12"]["note_key"] == osv.NOTE_SYNC_FAILED
        assert (tmp_path / "osv" / "debian-12.index.json").read_bytes() == before
    assert not list((tmp_path / "osv").glob("*.zip"))


def test_sync_rejects_unsafe_member_names(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.json", json.dumps(records()[0]))
    opener = FakeOpener({_urls()["Debian"]: buf.getvalue()})
    res = osv.sync(tmp_path, ["Debian:12"], opener=opener, now_fn=_now, rate_limit_s=0)
    assert res["ok"] is False and osv.load_index(tmp_path, "Debian:12") is None
    assert not (tmp_path.parent / "evil.json").exists()


def test_sync_only_contacts_osv_host(tmp_path):
    opener = FakeOpener({})
    osv.sync(tmp_path, ["Debian:12", "Alpine:v3.19", "Rocky Linux:9"], opener=opener, now_fn=_now, rate_limit_s=0)
    assert opener.requests and all(u.startswith("https://osv-vulnerabilities.storage.googleapis.com/")
                                   and u.endswith("/all.zip") for u in opener.requests)
    assert ff.ALLOWED_HOSTS["osv"] == {"osv-vulnerabilities.storage.googleapis.com"}


def test_load_index_rejects_wrong_schema_or_ecosystem(tmp_path):
    p = osv.index_path(tmp_path, "Debian:12")
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"schema": "axoltek.osv-index/1", "ecosystem": "Debian:11", "packages": {}}))
    assert osv.load_index(tmp_path, "Debian:12") is None
    p.write_text("not json")
    assert osv.load_index(tmp_path, "Debian:12") is None
    assert osv.load_index(tmp_path, "Ubuntu:22.04:LTS") is None

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for offline CPE->CVE correlation (Phase 2): banner parsing, version-range matching,
inventory correlation, F-VULN finding generation, and the NVD index builder."""
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.intel.cpe_match import (NvdIndex, parse_banner, vcmp, correlate_services)
from axoltek.intel import vuln_correlate, nvd_build


# Fixture index: Apache httpd path-traversal (KEV), OpenSSH, nginx.
FIXTURE_INDEX = {
    "apache:http_server": [
        {"cve": "CVE-2021-41773", "baseSeverity": "CRITICAL",
         "versionStartIncluding": "2.4.49", "versionEndIncluding": "2.4.49"},
        {"cve": "CVE-2021-42013", "baseSeverity": "CRITICAL",
         "versionStartIncluding": "2.4.49", "versionEndExcluding": "2.4.51"},
    ],
    "openbsd:openssh": [
        {"cve": "CVE-2020-15778", "baseSeverity": "HIGH",
         "versionEndExcluding": "8.4"},
    ],
    "nginx:nginx": [
        {"cve": "CVE-2019-20372", "baseSeverity": "MEDIUM",
         "versionStartIncluding": "0.7.12", "versionEndExcluding": "1.17.7"},
    ],
}


class VersionCompareTests(unittest.TestCase):
    def test_ordering(self):
        self.assertEqual(vcmp("2.4.49", "2.4.50"), -1)
        self.assertEqual(vcmp("2.4.50", "2.4.49"), 1)
        self.assertEqual(vcmp("2.4.49", "2.4.49"), 0)
        self.assertEqual(vcmp("1.18", "1.18.0"), 0)    # trailing .0 is the same release
        self.assertEqual(vcmp("1.18", "1.18.1"), -1)   # but .1 is higher
        self.assertEqual(vcmp("10.0", "9.9"), 1)       # numeric, not lexical

    def test_prerelease_below_release(self):
        self.assertEqual(vcmp("1.0", "1.0rc1"), 1)     # release outranks prerelease


class BannerParseTests(unittest.TestCase):
    def test_product_and_version(self):
        p = parse_banner("Apache httpd 2.4.49")
        self.assertEqual(p["product"], "apache httpd")
        self.assertEqual(p["version"], "2.4.49")

    def test_versionless_returns_none(self):
        self.assertIsNone(parse_banner("nginx"))
        self.assertIsNone(parse_banner("LimitlessLED smart lightbulb bridge httpd"))


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.idx = NvdIndex(FIXTURE_INDEX)

    def test_in_range_hit(self):
        hits = self.idx.match("apache", "http_server", "2.4.49")
        cves = {h["cve"] for h in hits}
        self.assertIn("CVE-2021-41773", cves)
        self.assertIn("CVE-2021-42013", cves)

    def test_out_of_range_miss(self):
        self.assertEqual(self.idx.match("apache", "http_server", "2.4.51"), [])

    def test_fixed_version_reported(self):
        hits = {h["cve"]: h for h in self.idx.match("apache", "http_server", "2.4.50")}
        # 2.4.50 is < 2.4.51 (42013 range) but > 2.4.49 (41773 endIncluding) -> only 42013
        self.assertIn("CVE-2021-42013", hits)
        self.assertNotIn("CVE-2021-41773", hits)
        self.assertEqual(hits["CVE-2021-42013"]["fixed_version"], "2.4.51")

    def test_endexcluding_boundary(self):
        self.assertTrue(self.idx.match("openbsd", "openssh", "8.3"))
        self.assertEqual(self.idx.match("openbsd", "openssh", "8.4"), [])  # excluded

    def test_correlate_services_from_banner(self):
        services = ["80/http", "80/http (Apache httpd 2.4.49)", "22/ssh (OpenSSH 7.9p1)"]
        res = correlate_services(services, self.idx)
        cves = {r["cve"] for r in res}
        self.assertIn("CVE-2021-41773", cves)
        self.assertIn("CVE-2020-15778", cves)  # openssh 7.9 < 8.4
        self.assertTrue(all(r["confidence"] == "potential" for r in res))

    def test_versionless_service_no_match(self):
        self.assertEqual(correlate_services(["80/http (nginx)"], self.idx), [])

    def test_empty_index_is_noop(self):
        self.assertFalse(NvdIndex({}).loaded)
        self.assertEqual(correlate_services(["80/http (Apache httpd 2.4.49)"], NvdIndex({})), [])


class WriteFindingsTests(unittest.TestCase):
    def test_writes_f_vuln_with_real_cve(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            inv = [{"ip": "10.0.0.5", "class": "host",
                    "services": ["80/http (Apache httpd 2.4.49)", "22/ssh (OpenSSH 7.9)"]}]
            (eng / "assets" / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
            res = vuln_correlate.write_vuln_findings(str(eng), index=NvdIndex(FIXTURE_INDEX))
            self.assertTrue(res["findings"])
            md = sorted((eng / "findings").glob("f-vuln-*.md"))
            self.assertTrue(md)
            text = md[0].read_text(encoding="utf-8")
            self.assertIn("cve: CVE-", text)
            self.assertIn("workstream: patch", text)
            self.assertIn("confidence: potential", text)
            # Canonical CVE-on-host check id (docs/CREDENTIALED-DEPTH-DESIGN.md 4.2); the retired
            # nvd-cpe-correlation id is migrated by the lifecycle store.
            self.assertIn("check_id: cve-on-host", text)
            self.assertNotIn("nvd-cpe-correlation", text)
            self.assertIn("match_source: nvd-banner", text)

    def test_rerun_replaces_own_files_only(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "findings").mkdir()
            inv = [{"ip": "10.0.0.5", "class": "host", "services": ["80/http (Apache httpd 2.4.49)"]}]
            (eng / "assets" / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
            stale = eng / "findings" / "f-vuln-99-stale.md"
            stale.write_text("id: F-VULN-99\ntitle: stale\n", encoding="utf-8")
            cred = eng / "findings" / "f-vuln-cred-01-10_0_0_5.md"
            cred.write_text("id: F-VULN-CRED-01\ntitle: keep\n", encoding="utf-8")
            vuln_correlate.write_vuln_findings(str(eng), index=NvdIndex(FIXTURE_INDEX))
            first = sorted(p.name for p in (eng / "findings").glob("f-vuln-[0-9]*.md"))
            vuln_correlate.write_vuln_findings(str(eng), index=NvdIndex(FIXTURE_INDEX))
            second = sorted(p.name for p in (eng / "findings").glob("f-vuln-[0-9]*.md"))
            self.assertFalse(stale.exists())
            self.assertTrue(cred.exists())
            self.assertEqual(first, second)

    def test_no_index_is_graceful(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "assets" / "inventory.json").write_text(json.dumps([]), encoding="utf-8")
            res = vuln_correlate.write_vuln_findings(str(eng), index=NvdIndex({}))
            self.assertEqual(res["findings"], [])
            self.assertIn("not present", res["note"])


class NvdBuildTests(unittest.TestCase):
    def test_add_cve_extracts_ranges_and_severity(self):
        raw_cve = {
            "id": "CVE-2021-41773",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}
            ]}]}],
        }
        idx = {}
        nvd_build.add_cve(idx, raw_cve)
        self.assertIn("apache:http_server", idx)
        rule = idx["apache:http_server"][0]
        self.assertEqual(rule["cve"], "CVE-2021-41773")
        self.assertEqual(rule["baseSeverity"], "CRITICAL")
        self.assertEqual(rule["exact"], "2.4.49")

    def test_build_index_roundtrip(self):
        feed = {"vulnerabilities": [{"cve": {
            "id": "CVE-2020-15778",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "8.4"}
            ]}]}],
        }}]}
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / "raw"; raw.mkdir()
            (raw / "feed.json").write_text(json.dumps(feed), encoding="utf-8")
            out = Path(td) / "product-index.json"
            stats = nvd_build.build_index(raw, out)
            self.assertEqual(stats["cves"], 1)
            built = NvdIndex.from_dir(Path(td))
            self.assertTrue(built.match("openbsd", "openssh", "8.0"))
            self.assertEqual(built.match("openbsd", "openssh", "8.4"), [])

    def test_add_cve_records_running_on_platforms(self):
        # Synthetic NVD 2.0 record: an AND configuration (vulnerable app node + non-vulnerable OS node),
        # a plain OR configuration, and a target_sw-qualified match.
        raw_cve = {
            "id": "CVE-2099-7001",
            "configurations": [
                {"operator": "AND", "nodes": [
                    {"operator": "OR", "cpeMatch": [
                        {"vulnerable": True, "criteria": "cpe:2.3:a:example:viewer:*:*:*:*:*:*:*:*",
                         "versionEndExcluding": "3.2"}]},
                    {"operator": "OR", "cpeMatch": [
                        {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]},
                ]},
                {"nodes": [{"operator": "OR", "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:example:agent:*:*:*:*:*:*:*:*",
                     "versionEndExcluding": "1.5"}]}]},
                {"nodes": [{"operator": "OR", "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:example:plugin:*:*:*:*:*:android:*:*",
                     "versionEndExcluding": "2.0"}]}]},
            ],
        }
        idx = {}
        nvd_build.add_cve(idx, raw_cve)
        self.assertEqual(idx["example:viewer"][0]["platforms"], ["microsoft:windows"])
        self.assertEqual(idx["example:agent"][0]["platforms"], [])
        self.assertEqual(idx["example:plugin"][0]["platforms"], ["android"])
        # The non-vulnerable "running on" CPE never becomes a rule of its own.
        self.assertNotIn("microsoft:windows", idx)

    def test_add_cve_and_node_siblings(self):
        # Older shape: one node with operator AND mixing the vulnerable and the running-on CPE.
        raw_cve = {"id": "CVE-2099-7002", "configurations": [{"nodes": [{"operator": "AND", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:1.0:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}]}
        idx = {}
        nvd_build.add_cve(idx, raw_cve)
        self.assertEqual(idx["example:tool"][0]["platforms"], ["linux:linux_kernel"])
        self.assertEqual(idx["example:tool"][0]["exact"], "1.0")


if __name__ == "__main__":
    unittest.main()

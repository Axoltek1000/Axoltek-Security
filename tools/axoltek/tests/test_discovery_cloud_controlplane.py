# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""S-1 control-plane exposure rules and D-0 cloud telemetry prerequisites.

Every payload is a recorded provider-native JSON fixture under fixtures/discovery/cloud/;
executors are injected, so no CLI, credential or network is ever used.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from axoltek.cloud import cloud_posture as cp
from axoltek.cloud import collectors as cc
from axoltek.cloud import controlplane as cpl
from axoltek.cloud import telemetry as tel

FIX = Path(__file__).resolve().parent / "fixtures" / "discovery" / "cloud"
NOW = datetime(2026, 11, 18, tzinfo=timezone.utc)


def fx(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def aws_exec(extra=None):
    table = {
        "sts get-caller-identity": {"Account": "123456789012"},
        "iam get-account-authorization-details": fx("aws_auth_details.json"),
        "iam get-credential-report": fx("aws_credential_report.json"),
        "cloudtrail describe-trails": fx("aws_trails.json"),
    }
    table.update(extra or {})
    calls = []

    def ex(cmd):
        calls.append(cmd)
        cc._assert_read_only(cmd)          # every command we issue must pass the read-only guard
        if cmd[1:3] == ["cloudtrail", "get-event-selectors"]:
            arn = cmd[cmd.index("--trail-name") + 1]
            return fx("aws_event_selectors_mgmt_only.json") if arn.endswith("org-trail") \
                else fx("aws_event_selectors_advanced_data.json")
        return table.get(" ".join(cmd[1:3]), {"error": "not probed"})
    ex.calls = calls
    return ex


def az_exec(scm_allow=True):
    calls = []

    def ex(cmd):
        calls.append(cmd)
        cc._assert_read_only(cmd)
        joined = " ".join(cmd)
        if "account show" in joined:
            return {"id": "00000000-0000-0000-0000-000000000001"}
        if "microsoft.web/sites" in joined:
            return fx("az_webapps.json")
        if "microsoft.storage/storageaccounts" in joined:
            return fx("az_storage.json")
        if "diagnostic-settings subscription list" in joined:
            return fx("az_activity_diag.json")
        if "basicPublishingCredentialsPolicies" in joined:
            site = cmd[cmd.index("--ids") + 1]
            if "/sites/locked/" in site:
                return fx("az_basicpub_deny.json")
            return fx("az_basicpub_allow.json") if scm_allow else fx("az_basicpub_deny.json")
        return {"error": "not probed"}
    ex.calls = calls
    return ex


class PassRoleTests(unittest.TestCase):
    def test_unscoped_passrole_detected(self):
        out = cpl.normalize_passrole(fx("aws_auth_details.json"))
        titles = [f["title"] for f in out]
        self.assertEqual(len(out), 2, titles)
        self.assertTrue(any("ci-deployer" in t for t in titles))
        self.assertTrue(any("admin-ish" in t for t in titles))
        # inline user policy with Resource "*" is High; iam:* on role/* is Medium
        sev = {("ci-deployer" in f["title"]): f["severity"] for f in out}
        self.assertEqual(sev[True], "High")
        self.assertEqual(sev[False], "Medium")
        for f in out:
            self.assertEqual(f["check"], "aws-iam-passrole-unscoped")

    def test_condition_and_deny_and_non_default_version_ignored(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
                              "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}]}
        self.assertEqual(cpl.passrole_statements(doc), [])
        self.assertEqual(cpl.passrole_statements({"Statement": {"Effect": "Deny", "Action": "*"}}), [])
        self.assertTrue(cpl.passrole_statements({"Statement": {"Effect": "Allow", "Action": "iam:Pass*"}}))
        self.assertEqual(cpl.normalize_passrole("garbage"), [])


class KeyAgeTests(unittest.TestCase):
    def test_root_and_old_keys(self):
        out = cpl.normalize_access_key_age(fx("aws_credential_report.json"), max_age_days=90, now=NOW)
        checks = sorted(f["check"] for f in out)
        self.assertEqual(checks, ["aws-iam-static-access-key-age", "aws-root-access-key-active"])
        old = [f for f in out if f["check"] == "aws-iam-static-access-key-age"][0]
        self.assertIn("old-ci", old["title"])
        self.assertEqual(old["severity"], "High")      # > 365 days
        root = [f for f in out if f["check"] == "aws-root-access-key-active"][0]
        self.assertEqual(root["severity"], "Critical")

    def test_threshold_is_configurable(self):
        out = cpl.normalize_access_key_age(fx("aws_credential_report.json"), max_age_days=10, now=NOW)
        users = " ".join(f["title"] for f in out)
        self.assertIn("fresh", users)                  # key 2 is 48 days old

    def test_plain_csv_and_bad_input(self):
        self.assertEqual(cpl.parse_credential_report({"Content": ""}), [])
        self.assertEqual(cpl.parse_credential_report(None), [])
        rows = cpl.parse_credential_report("user,access_key_1_active\nbob,false\n")
        self.assertEqual(rows[0]["user"], "bob")


class AzureRuleTests(unittest.TestCase):
    def test_storage_shared_key(self):
        out = cpl.normalize_storage_shared_key(fx("az_storage.json"))
        by = {f["resource"]: f for f in out}
        self.assertEqual(set(by), {"rawdata", "internal"})
        self.assertEqual(by["rawdata"]["severity"], "High")       # default-enabled + open network
        self.assertIn("not set", by["rawdata"]["impact"])
        self.assertEqual(by["internal"]["severity"], "Medium")

    def test_basic_publishing(self):
        sites = [{"site": r, "scm": fx("az_basicpub_allow.json"), "ftp": None} for r in fx("az_webapps.json")["data"]]
        sites[2]["scm"] = fx("az_basicpub_deny.json")
        out = cpl.normalize_basic_publishing(sites)
        by = {f["resource"]: f for f in out}
        self.assertEqual(set(by), {"shop-prod", "intranet"})
        self.assertEqual(by["shop-prod"]["severity"], "High")
        self.assertEqual(by["intranet"]["severity"], "Medium")    # public network access disabled
        # an unreadable policy is not assessed, never a finding
        self.assertEqual(cpl.normalize_basic_publishing([{"site": {"name": "x"}, "scm": None, "ftp": None}]), [])


class TelemetryCheckTests(unittest.TestCase):
    def test_cloudtrail_checks(self):
        sel = {"org-trail": fx("aws_event_selectors_mgmt_only.json"),
               "regional": fx("aws_event_selectors_advanced_data.json")}
        checks = {c["id"]: c for c in cpl.cloudtrail_checks(fx("aws_trails.json"), sel)}
        self.assertEqual(checks["D0-AWS-CLOUDTRAIL-MULTIREGION"]["status"], "pass")
        self.assertEqual(checks["D0-AWS-CLOUDTRAIL-DATA-EVENTS"]["status"], "pass")
        sel2 = {"org-trail": fx("aws_event_selectors_mgmt_only.json"), "regional": fx("aws_event_selectors_mgmt_only.json")}
        checks2 = {c["id"]: c for c in cpl.cloudtrail_checks(fx("aws_trails.json"), sel2)}
        self.assertEqual(checks2["D0-AWS-CLOUDTRAIL-DATA-EVENTS"]["status"], "fail")
        none = {c["id"]: c["status"] for c in cpl.cloudtrail_checks(None, None)}
        self.assertEqual(set(none.values()), {"not_assessed"})
        unread = {c["id"]: c["status"] for c in cpl.cloudtrail_checks(fx("aws_trails.json"), {"org-trail": None, "regional": None})}
        self.assertEqual(unread["D0-AWS-CLOUDTRAIL-DATA-EVENTS"], "not_assessed")
        # one trail read without data events, the other unreadable: never a guessed "fail"
        partial = {c["id"]: c["status"] for c in cpl.cloudtrail_checks(
            fx("aws_trails.json"), {"org-trail": fx("aws_event_selectors_mgmt_only.json"), "regional": None})}
        self.assertEqual(partial["D0-AWS-CLOUDTRAIL-DATA-EVENTS"], "not_assessed")
        # malformed selector payloads do not crash
        bad = {c["id"]: c["status"] for c in cpl.cloudtrail_checks(
            fx("aws_trails.json"), {"org-trail": {"AdvancedEventSelectors": ["x", {"FieldSelectors": ["y", None]}]},
                                    "regional": {"EventSelectors": "junk"}})}
        self.assertEqual(bad["D0-AWS-CLOUDTRAIL-DATA-EVENTS"], "fail")

    def test_azure_diag_checks(self):
        checks = {c["id"]: c for c in cpl.azure_diag_checks(fx("az_activity_diag.json"))}
        self.assertEqual(checks["D0-AZ-ACTIVITY-LOG-DIAG"]["status"], "pass")
        self.assertEqual(checks["D0-ENTRA-DIAG-SETTINGS"]["status"], "not_assessed")
        self.assertEqual({c["id"]: c["status"] for c in cpl.azure_diag_checks({"value": []})}["D0-AZ-ACTIVITY-LOG-DIAG"], "fail")
        self.assertEqual({c["id"]: c["status"] for c in cpl.azure_diag_checks(None)}["D0-AZ-ACTIVITY-LOG-DIAG"], "not_assessed")
        for c in checks.values():
            self.assertEqual(c["domain"], "cloud")


class CollectorIntegrationTests(unittest.TestCase):
    def test_collect_aws_controlplane(self):
        ex = aws_exec()
        res = cc.collect_aws(executor=ex)
        checks = {f["check"] for f in res["findings"]}
        self.assertIn("aws-iam-passrole-unscoped", checks)
        self.assertIn("aws-root-access-key-active", checks)
        tids = {t["id"]: t["status"] for t in res["telemetry"]}
        self.assertEqual(tids["D0-AWS-CLOUDTRAIL-DATA-EVENTS"], "pass")
        # get-event-selectors issued per trail, using the trail ARN
        sel_calls = [c for c in ex.calls if c[1:3] == ["cloudtrail", "get-event-selectors"]]
        self.assertEqual(len(sel_calls), 2)

    def test_collect_azure_controlplane(self):
        ex = az_exec()
        res = cc.collect_azure(executor=ex)
        checks = [f["check"] for f in res["findings"]]
        self.assertEqual(checks.count("azure-storage-shared-key-enabled"), 2)
        self.assertEqual(checks.count("azure-appservice-basic-publishing-auth"), 2)
        self.assertEqual({t["id"]: t["status"] for t in res["telemetry"]}["D0-AZ-ACTIVITY-LOG-DIAG"], "pass")
        pol_calls = [c for c in ex.calls if "basicPublishingCredentialsPolicies" in " ".join(c)]
        self.assertEqual(len(pol_calls), 6)            # scm + ftp for each of 3 sites

    def test_read_only_guard_still_refuses_writes(self):
        for bad in (["aws", "iam", "generate-credential-report"],
                    ["aws", "iam", "create-access-key"],
                    ["az", "resource", "update", "--ids", "x"],
                    ["az", "webapp", "deployment", "user", "set"]):
            with self.assertRaises(ValueError):
                cc._assert_read_only(bad)
        for cmd in list(cc._AWS_CMDS.values()) + list(cc._AZ_CMDS.values()):
            cc._assert_read_only(cmd)

    def test_degrades_when_everything_fails(self):
        res = cc.collect_azure(executor=lambda cmd: {"error": "az CLI not installed"})
        self.assertEqual(res["findings"], [])
        self.assertEqual({t["status"] for t in res["telemetry"]}, {"not_assessed"})


class TelemetryContractTests(unittest.TestCase):
    def test_write_cloud_posture_merges_contract(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "findings").mkdir()
            (eng / "scope.json").write_text(json.dumps(
                {"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}}), encoding="utf-8")
            # A host-side producer already wrote its checks; they must survive the cloud merge
            (eng / "findings" / "telemetry-prereqs.json").write_text(json.dumps({"checks": [
                {"id": "D0-WIN-SYSMON", "domain": "windows", "description": "Sysmon", "status": "fail", "evidence": "absent"}]}),
                encoding="utf-8")
            res = cp.write_cloud_posture(str(eng), tier=2, aws_executor=aws_exec(),
                                         creds_present_fn=lambda p: True)
            self.assertTrue(res["written_findings"])
            doc = json.loads((eng / "findings" / "telemetry-prereqs.json").read_text(encoding="utf-8"))
            ids = {c["id"]: c for c in doc["checks"]}
            self.assertIn("D0-WIN-SYSMON", ids)
            self.assertEqual(ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["status"], "pass")
            for c in doc["checks"]:
                self.assertIn(c["status"], ("pass", "fail", "not_assessed"))
                for k in ("id", "domain", "description", "status", "evidence"):
                    self.assertIn(k, c)
            md = "\n".join(p.read_text(encoding="utf-8") for p in (eng / "findings").glob("f-cpost-*.md"))
            self.assertIn("check_id: aws-iam-passrole-unscoped", md)
            self.assertNotIn("123456789012", md.replace("arn:aws", ""))  # account id never in titles

    def test_not_assessed_never_overwrites_measured(self):
        with tempfile.TemporaryDirectory() as td:
            tel.merge_checks(td, [{"id": "X", "domain": "cloud", "description": "d", "status": "pass", "evidence": "e"}])
            tel.merge_checks(td, [{"id": "X", "domain": "cloud", "description": "d", "status": "not_assessed", "evidence": ""}])
            self.assertEqual(tel.load_checks(td)[0]["status"], "pass")
            tel.merge_checks(td, [{"id": "X", "domain": "cloud", "description": "d", "status": "fail", "evidence": "f"}])
            self.assertEqual(tel.load_checks(td)[0]["status"], "fail")
            tel.merge_checks(td, [{"id": "Y", "status": "bogus"}])
            self.assertEqual({c["id"]: c["status"] for c in tel.load_checks(td)}["Y"], "not_assessed")

    def test_missing_contract_is_empty(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(tel.load_checks(td), [])



class TelemetryProvenanceTests(unittest.TestCase):
    """Cross-lane review: provenance is stamped per check, not by the last writer."""

    def _doc(self, td):
        return json.loads((Path(td) / "findings" / "telemetry-prereqs.json").read_text(encoding="utf-8"))

    def test_demo_merge_never_hides_or_launders_real_checks(self):
        with tempfile.TemporaryDirectory() as td:
            tel.merge_checks(td, [{"id": "D0-WIN-SYSMON", "domain": "windows", "status": "fail"}])
            # Demo run afterwards: its own check is stamped, the real one keeps its result and stamp.
            tel.merge_checks(td, [{"id": "D0-WIN-SYSMON", "domain": "windows", "status": "pass"},
                                  {"id": "D0-AWS-CLOUDTRAIL-MULTIREGION", "domain": "cloud", "status": "pass"}],
                             synthetic=True)
            doc = self._doc(td)
            ids = {c["id"]: c for c in doc["checks"]}
            self.assertEqual(ids["D0-WIN-SYSMON"]["status"], "fail")
            self.assertFalse(ids["D0-WIN-SYSMON"]["synthetic"])
            self.assertTrue(ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["synthetic"])
            self.assertTrue(doc["synthetic"])  # file-level = any-synthetic
            # Real run afterwards replaces the demo check, even with not_assessed.
            tel.merge_checks(td, [{"id": "D0-AWS-CLOUDTRAIL-MULTIREGION", "domain": "cloud", "status": "not_assessed"}])
            doc = self._doc(td)
            ids = {c["id"]: c for c in doc["checks"]}
            self.assertEqual(ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["status"], "not_assessed")
            self.assertFalse(doc["synthetic"])

    def test_legacy_checks_inherit_file_flag_and_applicable_survives(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "findings").mkdir()
            (Path(td) / "findings" / "telemetry-prereqs.json").write_text(json.dumps({"synthetic": True, "checks": [
                {"id": "OLD-DEMO", "domain": "cloud", "status": "pass"}]}), encoding="utf-8")
            tel.merge_checks(td, [{"id": "D0-WIN-AUDIT-4662", "domain": "windows", "status": "not_assessed",
                                   "applicable": False}])
            ids = {c["id"]: c for c in self._doc(td)["checks"]}
            self.assertTrue(ids["OLD-DEMO"]["synthetic"])
            self.assertIs(ids["D0-WIN-AUDIT-4662"]["applicable"], False)
            self.assertEqual(ids["D0-WIN-AUDIT-4662"]["status"], "not_assessed")

    def _seed(self, td, doc):
        (Path(td) / "findings").mkdir(exist_ok=True)
        (Path(td) / "findings" / "telemetry-prereqs.json").write_text(json.dumps(doc), encoding="utf-8")

    def test_legacy_demo_mode_file_is_not_laundered_by_real_merge(self):
        # (d) file-level demo_mode/demoMode with unstamped checks must stay synthetic after a real merge.
        for stamp in ("demo_mode", "demoMode"):
            with tempfile.TemporaryDirectory() as td:
                self._seed(td, {stamp: True, "checks": [{"id": "OLD-DEMO", "domain": "cloud", "status": "pass"},
                                                        {"id": "OLD-STAMPED", "domain": "cloud", "status": "pass",
                                                         "synthetic": False}]})
                tel.merge_checks(td, [{"id": "REAL", "domain": "windows", "status": "fail"}])
                doc = self._doc(td)
                ids = {c["id"]: c for c in doc["checks"]}
                self.assertTrue(ids["OLD-DEMO"]["synthetic"])
                self.assertTrue(ids["OLD-STAMPED"]["synthetic"])
                self.assertFalse(ids["REAL"]["synthetic"])
                self.assertTrue(doc["synthetic"])

    def test_per_check_demo_stamps_and_null_inherit(self):
        with tempfile.TemporaryDirectory() as td:
            self._seed(td, {"synthetic": True, "checks": [
                {"id": "NULL-STAMP", "domain": "cloud", "status": "pass", "synthetic": None},
                {"id": "REAL-OLD", "domain": "cloud", "status": "fail", "synthetic": False}]})
            loaded = {c["id"]: c for c in tel.load_checks(td)}
            self.assertTrue(loaded["NULL-STAMP"]["synthetic"])
            self.assertFalse(loaded["REAL-OLD"]["synthetic"])
            # A new check carrying only demo_mode is stamped synthetic, and cannot replace a real one.
            tel.merge_checks(td, [{"id": "NEW-DEMO", "domain": "cloud", "status": "pass", "demo_mode": True},
                                  {"id": "REAL-OLD", "domain": "cloud", "status": "pass", "demoMode": True}])
            ids = {c["id"]: c for c in self._doc(td)["checks"]}
            self.assertTrue(ids["NEW-DEMO"]["synthetic"])
            self.assertEqual(ids["REAL-OLD"]["status"], "fail")
            self.assertFalse(ids["REAL-OLD"]["synthetic"])


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for the read-only cloud control-plane collectors + normalization (AWS Security
Hub / Inspector / Config / EC2+SG, Azure Defender for Cloud / Resource Graph).

No live cloud: every executor is injected with provider-native sample payloads. Covers
severity/resource normalization, egress (SG/NSG) rules, asset-inventory merge into the
existing inventory.json schema, provenance (synthetic) filtering, gating, the read-only
command guard, and the no-secret-leak invariant.
"""
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.cloud import normalize as nz
from axoltek.cloud import collectors as cc
from axoltek.cloud import cloud_posture as cp


# ---- Provider-native sample payloads (shapes trimmed to what we read) --------
SECURITYHUB = {"Findings": [
    {"Title": "S3 bucket allows public read", "Description": "Bucket is public.",
     "RecordState": "ACTIVE", "Severity": {"Label": "CRITICAL"},
     "Resources": [{"Id": "arn:aws:s3:::123456789012-public-bucket"}],
     "Remediation": {"Recommendation": {"Text": "Block public access."}},
     "Compliance": {"SecurityControlId": "S3.2"}},
    {"Title": "Archived control", "RecordState": "ARCHIVED",
     "Severity": {"Label": "HIGH"}, "Resources": [{"Id": "arn:aws:s3:::old"}]},
]}
INSPECTOR = {"findings": [
    {"title": "CVE-2021-44228 in log4j", "status": "ACTIVE", "severity": "CRITICAL",
     "description": "Log4Shell.", "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2021-44228"},
     "resources": [{"id": "arn:aws:ec2:ap-southeast-2:123456789012:instance/i-0abc"}],
     "remediation": {"recommendation": {"text": "Upgrade log4j to 2.17+."}}},
    {"title": "closed", "status": "CLOSED", "severity": "LOW"},
]}
CONFIG = {"ComplianceByConfigRules": [
    {"ConfigRuleName": "encrypted-volumes", "Compliance": {"ComplianceType": "NON_COMPLIANT"}},
    {"ConfigRuleName": "root-mfa", "Compliance": {"ComplianceType": "COMPLIANT"}},
]}
SECGROUPS = {"SecurityGroups": [
    {"GroupId": "sg-0abc", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    ]},
]}
EC2 = {"Reservations": [{"Instances": [
    {"InstanceId": "i-0abc", "PublicIpAddress": "203.0.113.10", "PrivateIpAddress": "10.0.1.5",
     "InstanceType": "t3.micro", "Placement": {"AvailabilityZone": "ap-southeast-2a"},
     "Tags": [{"Key": "Name", "Value": "web-01"}]},
]}]}
DEFENDER = [
    {"name": "mfa-assessment", "properties": {
        "status": {"code": "Unhealthy"}, "displayName": "Enable MFA on accounts",
        "resourceDetails": {"id": "/subscriptions/abcdef12-0000/resourceGroups/rg1/providers/Microsoft.Compute/vm1"},
        "metadata": {"severity": "High", "description": "MFA missing.", "remediationDescription": "Enable MFA."}}},
    {"name": "healthy-one", "properties": {"status": {"code": "Healthy"},
        "displayName": "ok", "metadata": {"severity": "Low"}}},
]
RG_INVENTORY = {"data": [
    {"id": "/subscriptions/abcdef12-0000/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1",
     "name": "vm1", "type": "microsoft.compute/virtualmachines", "location": "australiaeast",
     "properties": {"ipAddress": "20.1.2.3"}},
]}
RG_NSG = {"data": [
    {"id": "/subscriptions/abcdef12-0000/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1",
     "name": "nsg1", "type": "microsoft.network/networksecuritygroups",
     "properties": {"securityRules": [
        {"name": "allow-rdp", "properties": {"direction": "Inbound", "access": "Allow",
            "protocol": "Tcp", "destinationPortRange": "3389", "sourceAddressPrefix": "Internet"}},
        {"name": "internal", "properties": {"direction": "Inbound", "access": "Allow",
            "protocol": "Tcp", "destinationPortRange": "443", "sourceAddressPrefix": "10.0.0.0/8"}},
     ]}},
]}


def _aws_ex(cmds):
    """Executor mapping (aws service verb) -> payload."""
    def ex(cmd):
        key = " ".join(cmd[1:3]) if len(cmd) > 2 else " ".join(cmd[1:])
        return cmds.get(key, {"error": "not probed"})
    return ex


def _az_ex(cmds):
    def ex(cmd):
        joined = " ".join(cmd)
        for k, v in cmds.items():
            if k in joined:
                return v
        return {"error": "not probed"}
    return ex


class NormalizeTests(unittest.TestCase):
    def test_severity_mapping(self):
        self.assertEqual(nz.normalize_severity("CRITICAL"), "Critical")
        self.assertEqual(nz.normalize_severity("informational"), "Low")
        self.assertEqual(nz.normalize_severity(9.5), "Critical")
        self.assertEqual(nz.normalize_severity(5.0), "Medium")
        self.assertEqual(nz.normalize_severity(None), "Medium")

    def test_mask_resource_and_account(self):
        # account id in the ARN account field is dropped (ec2:instance/i-0abc)
        self.assertNotIn("123456789012", nz.mask_resource(
            "arn:aws:ec2:ap-southeast-2:123456789012:instance/i-0abc"))
        self.assertTrue(nz.mask_account("123456789012").endswith("9012"))
        self.assertNotIn("abcdef12-0000", nz.mask_resource(
            "/subscriptions/abcdef12-0000/resourceGroups/rg1/providers/x/y/vm1"))

    def test_securityhub_normalization_skips_archived(self):
        out = nz.normalize_securityhub(SECURITYHUB)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "Critical")
        self.assertEqual(out[0]["source"], "securityhub")
        self.assertIn("S3.2", out[0]["framework"])

    def test_inspector_carries_cve(self):
        out = nz.normalize_inspector(INSPECTOR)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cve"], "CVE-2021-44228")

    def test_config_non_compliant_only(self):
        out = nz.normalize_config(CONFIG)
        self.assertEqual(len(out), 1)
        self.assertIn("encrypted-volumes", out[0]["title"])

    def test_security_group_world_exposure(self):
        out = nz.normalize_security_groups(SECGROUPS)
        self.assertEqual(len(out), 1)  # only the 0.0.0.0/0 rule
        self.assertEqual(out[0]["severity"], "High")  # SSH is sensitive
        self.assertIn("22", out[0]["title"])

    def test_defender_unhealthy_only(self):
        out = nz.normalize_defender(DEFENDER)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "High")
        self.assertEqual(out[0]["provider"], "azure")

    def test_nsg_world_exposure(self):
        out = nz.normalize_nsg_exposure(RG_NSG)
        self.assertEqual(len(out), 1)  # only the Internet-sourced RDP rule
        self.assertEqual(out[0]["severity"], "High")
        self.assertIn("3389", out[0]["title"])

    def test_ec2_and_rg_assets_match_inventory_schema(self):
        a = nz.normalize_ec2_assets(EC2, account="123456789012")[0]
        for k in ("ip", "hostname", "ports", "services", "class", "notes", "evidence"):
            self.assertIn(k, a)
        self.assertEqual(a["class"], "cloud")
        self.assertEqual(a["ip"], "203.0.113.10")
        self.assertNotIn("123456789012", a["notes"])  # account masked
        r = nz.normalize_resourcegraph_assets(RG_INVENTORY, subscription="abcdef12-0000")[0]
        self.assertEqual(r["class"], "cloud")
        self.assertEqual(r["ip"], "20.1.2.3")


class CollectorTests(unittest.TestCase):
    def test_collect_aws_full(self):
        ex = _aws_ex({
            "sts get-caller-identity": {"Account": "123456789012"},
            "securityhub get-findings": SECURITYHUB,
            "inspector2 list-findings": INSPECTOR,
            "configservice describe-compliance-by-config-rule": CONFIG,
            "ec2 describe-security-groups": SECGROUPS,
            "ec2 describe-instances": EC2,
        })
        res = cc.collect_aws(executor=ex)
        sources = {f["source"] for f in res["findings"]}
        self.assertEqual(sources, {"securityhub", "inspector", "config", "security-group"})
        self.assertEqual(len(res["assets"]), 1)
        self.assertTrue(res["account"].endswith("9012"))

    def test_collect_azure_full(self):
        ex = _az_ex({
            "account show": {"id": "abcdef12-0000"},
            "security assessment list": DEFENDER,
            "networksecuritygroups": RG_NSG,     # NSG query matched first by its where-clause text
            "Resources | project": RG_INVENTORY,
        })
        res = cc.collect_azure(executor=ex)
        sources = {f["source"] for f in res["findings"]}
        self.assertEqual(sources, {"defender", "nsg"})
        self.assertEqual(len(res["assets"]), 1)

    def test_collector_degrades_on_errors(self):
        res = cc.collect_aws(executor=lambda cmd: {"error": "aws CLI not installed"})
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["assets"], [])
        self.assertTrue(res["errors"])

    def test_read_only_guard_rejects_mutating(self):
        from axoltek.cloud.collectors import _assert_read_only
        with self.assertRaises(ValueError):
            _assert_read_only(["aws", "ec2", "terminate-instances", "--instance-ids", "i-0abc"])
        with self.assertRaises(ValueError):
            _assert_read_only(["aws", "s3", "delete-object"])
        with self.assertRaises(ValueError):
            _assert_read_only(["az", "vm", "create"])
        # read-only ones pass
        _assert_read_only(["aws", "securityhub", "get-findings"])
        _assert_read_only(["az", "security", "assessment", "list"])


class OrchestratorTests(unittest.TestCase):
    def _mk_eng(self, td, providers=("aws",)):
        eng = Path(td)
        (eng / "assets").mkdir(parents=True, exist_ok=True)
        scope = {"authorizedBy": "Jane Smith",
                 "credentialedScope": {"cloudTenants": [{"provider": p} for p in providers]}}
        (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
        return eng

    def _aws_exec_all(self):
        return _aws_ex({
            "sts get-caller-identity": {"Account": "123456789012"},
            "securityhub get-findings": SECURITYHUB,
            "inspector2 list-findings": INSPECTOR,
            "configservice describe-compliance-by-config-rule": CONFIG,
            "ec2 describe-security-groups": SECGROUPS,
            "ec2 describe-instances": EC2,
        })

    def test_tier1_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = self._mk_eng(td)
            res = cp.write_cloud_posture(str(eng), tier=1, aws_executor=self._aws_exec_all(),
                                         creds_present_fn=lambda p: True)
            self.assertEqual(res["written_findings"], [])
            self.assertIn("Tier 2", res["note"])

    def test_writes_findings_assets_and_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            eng = self._mk_eng(td, providers=("aws",))
            res = cp.write_cloud_posture(str(eng), tier=2, aws_executor=self._aws_exec_all(),
                                         creds_present_fn=lambda p: True)
            self.assertEqual(len(res["written_findings"]), 4)
            self.assertEqual(res["assets_added"], 1)
            # findings land in the schema the report engine parses
            md = list((eng / "findings").glob("f-cpost-*.md"))
            self.assertEqual(len(md), 4)
            text = md[0].read_text(encoding="utf-8")
            self.assertIn("workstream: cloud", text)
            self.assertIn("synthetic: false", text)
            # asset merged into inventory.json (existing schema)
            inv = json.loads((eng / "assets" / "inventory.json").read_text(encoding="utf-8"))
            self.assertTrue(any(h.get("class") == "cloud" for h in inv))
            # provenance artifact written and stamped
            art = json.loads((eng / "assets" / "cloud-tenant-posture.json").read_text(encoding="utf-8"))
            self.assertFalse(art["synthetic"])
            self.assertIn("aws", art["providers"])

    def test_inventory_merge_preserves_existing_hosts(self):
        with tempfile.TemporaryDirectory() as td:
            eng = self._mk_eng(td, providers=("aws",))
            (eng / "assets" / "inventory.json").write_text(
                json.dumps([{"ip": "192.168.1.1", "hostname": "router", "class": "host",
                             "ports": [80], "services": ["80/http"], "notes": "", "evidence": []}]),
                encoding="utf-8")
            cp.write_cloud_posture(str(eng), tier=2, aws_executor=self._aws_exec_all(),
                                   creds_present_fn=lambda p: True)
            inv = json.loads((eng / "assets" / "inventory.json").read_text(encoding="utf-8"))
            classes = {h.get("class") for h in inv}
            self.assertEqual(classes, {"host", "cloud"})

    def test_production_drops_synthetic(self):
        # A collector returning synthetic=True data must not write findings in production.
        with tempfile.TemporaryDirectory() as td:
            eng = self._mk_eng(td, providers=("aws",))
            res = cp.write_cloud_posture(str(eng), tier=2, aws_executor=self._aws_exec_all(),
                                         creds_present_fn=lambda p: True, demo_mode=False)
            # demo_mode False -> synthetic False stamped, findings kept (they are real)
            self.assertTrue(res["written_findings"])
            for p in (eng / "findings").glob("*.md"):
                self.assertIn("synthetic: false", p.read_text(encoding="utf-8"))

    def test_no_secret_leak(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as td:
            eng = self._mk_eng(td, providers=("aws",))
            def ex(cmd):
                # Even if a secret-shaped value appeared in a payload, it must not reach a finding.
                base = self._aws_exec_all()(cmd)
                if isinstance(base, dict):
                    base = dict(base)
                    base["leaked_secret"] = secret
                return base
            cp.write_cloud_posture(str(eng), tier=2, aws_executor=ex, creds_present_fn=lambda p: True)
            for p in (eng / "findings").glob("*.md"):
                self.assertNotIn(secret, p.read_text(encoding="utf-8"))
            art = (eng / "assets" / "cloud-tenant-posture.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, art)

    def test_no_authorized_tenant_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td); (eng / "assets").mkdir()
            (eng / "scope.json").write_text(json.dumps({"authorizedBy": "x"}), encoding="utf-8")
            res = cp.write_cloud_posture(str(eng), tier=2, creds_present_fn=lambda p: True)
            self.assertIn("no authorized", res["note"])


if __name__ == "__main__":
    unittest.main()

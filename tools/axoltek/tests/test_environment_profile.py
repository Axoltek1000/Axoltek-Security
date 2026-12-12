# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for environment autodiscovery (Phase 3): home hides all credential panels;
a domain/cloud/hybrid environment exposes exactly the right ones."""
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.discovery.environment_profile import classify, build_profile


HOME_INV = [
    {"ip": "10.0.0.1", "class": "router", "ports": [80, 443]},
    {"ip": "10.0.0.9", "class": "printer", "ports": [9100, 631]},
    {"ip": "10.0.0.20", "class": "iot", "ports": [80]},
]
DOMAIN_INV = HOME_INV + [{"ip": "10.0.0.10", "class": "dc", "hostname": "dc01.corp.example",
                          "ports": [88, 389, 445, 636]}]


class HomeTests(unittest.TestCase):
    def test_home_has_no_panels(self):
        p = classify(HOME_INV)
        self.assertEqual(p["environment"], "home")
        self.assertTrue(p["home"])
        self.assertEqual(p["credentialPanels"], [])
        self.assertFalse(p["domain"]["detected"])
        self.assertFalse(p["cloud"]["detected"])


class DomainTests(unittest.TestCase):
    def test_dc_class_triggers_domain(self):
        p = classify(DOMAIN_INV)
        self.assertEqual(p["environment"], "domain")
        self.assertIn("domain", p["credentialPanels"])
        self.assertTrue(p["domain"]["detected"])
        self.assertEqual(p["domain"]["domainName"], "corp.example")

    def test_ad_ports_without_dc_class(self):
        inv = [{"ip": "10.0.0.11", "class": "pc", "ports": [88, 389]}]
        p = classify(inv)
        self.assertTrue(p["domain"]["detected"])
        self.assertEqual(p["credentialPanels"], ["domain"])

    def test_operator_declared_domain(self):
        p = classify(HOME_INV, declared={"domain": {"name": "acme.local"}})
        self.assertTrue(p["domain"]["detected"])
        self.assertEqual(p["domain"]["domainName"], "acme.local")


class CloudTests(unittest.TestCase):
    def test_flows_never_auto_enable_cloud(self):
        # Ordinary home traffic to consumer google/microsoft/amazon must NOT classify as cloud.
        flows = [{"org": "Amazon.com, Inc."}, {"org": "Microsoft Azure"}, {"org": "Google LLC"}]
        p = classify(HOME_INV, flows=flows)
        self.assertFalse(p["cloud"]["detected"])
        self.assertEqual(p["environment"], "home")
        self.assertEqual(p["credentialPanels"], [])

    def test_declared_cloud_tenant(self):
        p = classify(HOME_INV, declared={"cloudTenants": [{"provider": "gcp"}]})
        self.assertIn("cloud-gcp", p["credentialPanels"])
        self.assertEqual(p["environment"], "cloud")

    def test_hybrid_requires_declared_cloud(self):
        p = classify(DOMAIN_INV, declared={"cloudTenants": [{"provider": "entra"}]})
        self.assertEqual(p["environment"], "hybrid")
        self.assertIn("domain", p["credentialPanels"])
        self.assertIn("cloud-entra", p["credentialPanels"])


class BuildProfileTests(unittest.TestCase):
    def test_writes_profile_file(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "assets" / "inventory.json").write_text(json.dumps(DOMAIN_INV), encoding="utf-8")
            (eng / "scope.json").write_text(json.dumps({"inScopeDomains": ["corp.example"]}), encoding="utf-8")
            p = build_profile(str(eng))
            self.assertEqual(p["environment"], "domain")
            written = json.loads((eng / "assets" / "environment-profile.json").read_text(encoding="utf-8"))
            self.assertEqual(written["schema"], "axoltek.environment-profile/1")
            self.assertIn("domain", written["credentialPanels"])

    def test_missing_inventory_is_home(self):
        with tempfile.TemporaryDirectory() as td:
            p = build_profile(td)
            self.assertEqual(p["environment"], "home")
            self.assertEqual(p["credentialPanels"], [])


class LinuxPanelTests(unittest.TestCase):
    """A3: 'linux' panel for SSH servers that are not Windows, printers or routers [design-AB 12]."""

    LINUX_INV = HOME_INV + [{"ip": "10.0.0.30", "class": "host", "ports": [22, 443]},
                            {"ip": "10.0.0.31", "class": "nas", "ports": [{"port": 22}]},
                            {"ip": "10.0.0.32", "class": "pc", "ports": [22, 3389]},
                            {"ip": "10.0.0.33", "class": "router", "ports": [22, 80]}]

    def test_home_without_ssh_has_no_linux_panel(self):
        p = classify(HOME_INV)
        self.assertFalse(p["linux"]["detected"])
        self.assertEqual(p["linux"]["hostCount"], 0)
        self.assertNotIn("linux", p["credentialPanels"])

    def test_ssh_servers_trigger_linux_panel_without_changing_environment(self):
        p = classify(self.LINUX_INV, pinned_count=1)
        self.assertTrue(p["linux"]["detected"])
        self.assertEqual(p["linux"]["hostCount"], 2)          # pc and router excluded
        self.assertEqual(p["linux"]["pinnedCount"], 1)
        self.assertEqual(p["credentialPanels"], ["linux"])
        self.assertEqual(p["environment"], "home")
        self.assertIn("env.linux.signal_ssh_hosts", p["linux"]["signalKeys"])
        self.assertTrue(all("{" not in s for s in p["linux"]["signals"]))

    def test_declared_linux_forces_panel_strictly(self):
        self.assertIn("linux", classify(HOME_INV, declared={"linux": {"authorized": True}})["credentialPanels"])
        self.assertNotIn("linux", classify(HOME_INV, declared={"linux": {"authorized": "true"}})["credentialPanels"])

    def test_domain_and_linux_panels_together(self):
        p = classify(DOMAIN_INV + self.LINUX_INV[3:])
        self.assertEqual(p["credentialPanels"][:2], ["domain", "linux"])

    def test_build_profile_counts_only_intact_pins(self):
        import base64
        import hashlib
        from axoltek.patch import ssh_hostkeys as hk
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "assets" / "inventory.json").write_text(json.dumps(self.LINUX_INV), encoding="utf-8")
            body = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + hashlib.sha256(b"k").digest()
            b = base64.b64encode(body).decode()
            hk.write_pins(eng, [{"host": "10.0.0.30", "keyType": "ssh-ed25519", "key": b, "sha256": hk.fingerprint(b)}])
            self.assertEqual(build_profile(str(eng))["linux"]["pinnedCount"], 1)
            pf = eng / hk.PINS_REL
            pf.write_text(pf.read_text(encoding="utf-8") + " ", encoding="utf-8")   # tamper
            self.assertEqual(build_profile(str(eng))["linux"]["pinnedCount"], 0)


if __name__ == "__main__":
    unittest.main()

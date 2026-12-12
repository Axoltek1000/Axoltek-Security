# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for the one-click tool-installer catalog (Phase 6 / roadmap #4)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # tools/ on path
import gui_server as g  # noqa: E402


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.cat = g.build_tools_catalog()

    def test_catalog_loads(self):
        self.assertTrue(self.cat["ok"])
        self.assertIn(self.cat["os"], ("windows", "linux", "macos"))
        self.assertGreater(len(self.cat["tools"]), 10)

    def test_known_tool_fields(self):
        nmap = next(t for t in self.cat["tools"] if t["id"] == "nmap")
        for k in ("name", "category", "cost", "purpose", "osInstallable", "installed", "sensitive"):
            self.assertIn(k, nmap)
        self.assertEqual(nmap["cost"], "free")
        self.assertFalse(nmap["sensitive"])

    def test_sensitive_flagging(self):
        by_id = {t["id"]: t for t in self.cat["tools"]}
        # Offensive Tier-2 categories are flagged sensitive.
        for tid in ("hashcat", "john"):
            if tid in by_id:
                self.assertTrue(by_id[tid]["sensitive"], f"{tid} should be sensitive")

    def test_tool_id_regex(self):
        self.assertTrue(g._TOOL_ID_RE.match("nmap"))
        self.assertTrue(g._TOOL_ID_RE.match("atomic-red-team"))
        self.assertFalse(g._TOOL_ID_RE.match("a b"))
        self.assertFalse(g._TOOL_ID_RE.match("rm;ls"))
        self.assertFalse(g._TOOL_ID_RE.match("-flag"))


if __name__ == "__main__":
    unittest.main()

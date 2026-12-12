# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Bridge-side checks for the v2.9 / v2.9.2 device features (no firmware source needed).

These were split out of the firmware source-level suites (v2.9 radio fixes, v2.9.2 IR RMT), which
now live with the private firmware repository. They pin the host bridge contract only:
  * Settings > Hardware Self-Test sits before [Back to Main] and the protected Factory Reset /
    Power Off indices are unchanged.
  * A MIFARE working-key label is never merged into the bridge state (second secret layer stays).
  * The IR carrier parameter is validated and the IR result fields are forwarded.
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
_bridge_path = ROOT / "tools" / "axoltek" / "rf" / "device_bridge.py"
_spec = importlib.util.spec_from_file_location("axoltek_device_bridge_v29b", _bridge_path)
db = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(db)


class V29BridgeContract(unittest.TestCase):
    def test_selftest_menu_item_added_before_back(self):
        settings = db.SUBMENU_ITEMS[8]
        self.assertEqual(settings[-1], "17. [Back to Main]")
        self.assertEqual(settings[-2], "16. Hardware Self-Test")
        # Factory Reset / Power Off indices are unchanged (still protected).
        self.assertEqual(settings[13], "14. Factory Reset")
        self.assertEqual(settings[14], "15. Power Off Device")

    def test_bridge_never_merges_the_key_label(self):
        bridge = db.AxoltekDeviceBridge(preferred_port="TEST_ONLY")
        bridge._merge_status_fields({"status": "ok", "nfc_working_key": "FF:FF:FF:FF:FF:FF (Factory)",
                                     "nfc_default_key_found": True, "nfc_key_audit": "default_key_found"})
        self.assertNotIn("nfc_working_key", bridge.state)
        self.assertTrue(bridge.state["nfc_default_key_found"])
        self.assertEqual(bridge.state["nfc_key_audit"], "default_key_found")
        self.assertIn("working_key", db._RESULT_SECRET_KEYS)          # second layer stays

    def test_bridge_passes_and_validates_carrier(self):
        self.assertEqual(db._ir_carrier_param({"carrier_hz": 40000}), 40000)
        self.assertEqual(db._ir_carrier_param({"carrier_hz": "56"}), 56000)
        self.assertEqual(db._ir_carrier_param({}), 0)
        with self.assertRaises(ValueError):
            db._ir_carrier_param({"carrier_hz": 33000})
        for k in ("carrier_hz", "repeats", "bits", "protocol_id"):
            self.assertIn(k, db.IR_RESULT_FIELDS)


if __name__ == "__main__":
    unittest.main()

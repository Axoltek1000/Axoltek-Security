# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for device/GUI interactions; never accesses physical hardware."""
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from axoltek.rf.device_bridge import AxoltekDeviceBridge


class DeviceInteractionTests(unittest.TestCase):
    def setUp(self):
        self.bridge = AxoltekDeviceBridge(preferred_port="TEST_ONLY")

    def test_failed_actions_do_not_claim_success_or_change_cached_settings(self):
        actions = ["pair_device", "show_pair_code", "set_rotation", "set_clock",
                   "wifi_connect", "wifi_promisc", "evil_portal", "subghz_scan",
                   "subghz_hop", "subghz_tx", "nfc_scan", "ble_scan", "nrf24_sweep",
                   "ir_tx", "ir_rx", "mic_listen", "fox_hunt", "nav", "wifi_llm_config",
                   "gui_prompt", "field_log_get", "field_log_mark", "ui_back",
                   "ui_select", "ui_left", "ui_right", "subghz_set_freq"]
        for action in actions:
            with self.subTest(action=action), patch.object(self.bridge, "send_rpc", return_value=None):
                before = copy.deepcopy(self.bridge.state)
                result = self.bridge.execute_command(action)
                self.assertFalse(result["ok"])
                self.assertIn("respond", result["error"])
                for key in ("rotation", "selected_menu", "field_checkpoints", "fox_hunt_active"):
                    self.assertEqual(self.bridge.state[key], before[key])

    def test_invalid_pin_after_previous_pairing_is_not_success(self):
        self.bridge.state["gui_paired"] = True
        with patch.object(self.bridge, "send_rpc", return_value={"status": "invalid_pin", "gui_paired": True}):
            result = self.bridge.execute_command("pair_device", {"pin": "000000"})
        self.assertFalse(result["ok"])
        self.assertFalse(result["device"]["gui_paired"])

    def test_pairing_requires_confirmation(self):
        for reply in ({"status": "ok"}, {"status": "paired", "gui_paired": False}):
            with patch.object(self.bridge, "send_rpc", return_value=reply):
                self.assertFalse(self.bridge.execute_command("pair_device")["ok"])
        with patch.object(self.bridge, "send_rpc", return_value={"status": "paired", "gui_paired": True}):
            self.assertTrue(self.bridge.execute_command("pair_device")["ok"])

    def test_wifi_password_whitespace_preserved(self):
        with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
            self.bridge.execute_command("wifi_connect", {"ssid": "test", "pass": " secret "})
        self.assertEqual(rpc.call_args.args[0]["pass"], " secret ")

    def test_config_forwards_and_clears_api_key_explicitly(self):
        for key in ("example-key", ""):
            with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
                self.bridge.execute_command("wifi_llm_config", {"api_key": key})
            self.assertEqual(rpc.call_args.args[0]["api_key"], key)

    def test_status_does_not_replace_wifi_connection_with_port_presence(self):
        self.bridge.state["connected"] = True
        with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}), patch.object(self.bridge, "detect_port", return_value=None):
            self.assertTrue(self.bridge.get_status()["device"]["connected"])

    def test_ui_controls_and_band_have_explicit_rpc_commands(self):
        for action, expected in (("ui_back", "back"), ("ui_select", "select"), ("ui_left", "turn"), ("ui_right", "turn")):
            with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
                self.assertTrue(self.bridge.execute_command(action)["ok"])
                self.assertEqual(rpc.call_args.args[0]["input"], expected)
        with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
            self.bridge.execute_command("subghz_set_freq", {"freq": 433.92})
            self.assertEqual(rpc.call_args.args[0], {"cmd": "subghz_set_freq", "freq": 433.92})

    def test_unknown_command_is_an_error(self):
        self.assertFalse(self.bridge.execute_command("typo")["ok"])


if __name__ == "__main__":
    unittest.main()

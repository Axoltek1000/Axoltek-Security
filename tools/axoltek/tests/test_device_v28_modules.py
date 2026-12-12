# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Bridge tests for the firmware v2.8 feature modules (LAN Tripwire / New-Device
Watch, Net Tools, USB modes, voice + spectrum) and the serial device-event
forwarding. All device I/O is mocked; nothing touches hardware or a network."""
import hashlib
import hmac
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from axoltek.rf import device_bridge as db  # noqa: E402
from axoltek.rf.device_bridge import AxoltekDeviceBridge  # noqa: E402

KEY = "ab" * 32


class SubmenuMirrorTests(unittest.TestCase):

    def test_existing_items_keep_their_indices_and_back_is_last(self):
        wifi = db.SUBMENU_ITEMS[0]
        self.assertEqual(wifi[:4], ["1. Scan & Inspect APs", "2. Probe/EAPOL Sniff", "3. Captive Portal AP", "4. Deauth WIDS Check"])
        for row in db.SUBMENU_ITEMS:
            self.assertTrue(row[-1].endswith("[Back to Main]"))
        self.assertEqual(db.SUBMENU_ITEMS[8][13], "14. Factory Reset")
        self.assertEqual(db.SUBMENU_ITEMS[8][14], "15. Power Off Device")


class DeviceEventTests(unittest.TestCase):
    EVT = {"v": 1, "device_id": "a1b2c3d4e5f6", "seq": 3, "boot": 77, "ts": "", "type": "canary_hit",
           "src_ip": "192.168.1.50", "src_mac": "", "dst_port": 445, "detail": "tripwire 445"}

    def test_extract_only_accepts_contract_events(self):
        self.assertEqual(db.extract_device_event({"evt": self.EVT}), self.EVT)
        self.assertIsNone(db.extract_device_event({"status": "ok", "evt": self.EVT}))
        self.assertIsNone(db.extract_device_event({"evt": dict(self.EVT, type="bogus")}))
        self.assertIsNone(db.extract_device_event({"status": "ok"}))

    def test_signature_matches_service_formula(self):
        body = json.dumps(self.EVT, separators=(",", ":")).encode()
        expected = hmac.new(bytes.fromhex(KEY), body, hashlib.sha256).hexdigest()
        self.assertEqual(db.sign_device_event_body(KEY, body), expected)
        with self.assertRaises(ValueError):
            db.sign_device_event_body("zz", body)

    def test_event_lines_are_buffered_and_listeners_called(self):
        bridge = AxoltekDeviceBridge(preferred_port="TEST_ONLY")
        seen = []
        bridge.add_event_listener(seen.append)
        self.assertTrue(bridge._handle_device_event_line({"evt": self.EVT}))
        self.assertFalse(bridge._handle_device_event_line({"status": "ok"}))
        self.assertEqual(seen, [self.EVT])
        res = bridge.execute_command("device_events")
        self.assertTrue(res["ok"])
        self.assertEqual(res["events"], [self.EVT])
        self.assertEqual(bridge.drain_device_events(), [])


class ModuleRpcTests(unittest.TestCase):
    def setUp(self):
        self.bridge = AxoltekDeviceBridge(preferred_port="TEST_ONLY")

    def test_every_module_command_reports_no_response(self):
        for action in db.MODULE_RPC_COMMANDS:
            if action == "set_alert_sink":
                continue
            with self.subTest(action=action), patch.object(self.bridge, "send_rpc", return_value=None):
                res = self.bridge.execute_command(action)
                self.assertFalse(res["ok"])
                self.assertIn("respond", res["error"])

    def test_device_error_code_is_surfaced(self):
        with patch.object(self.bridge, "send_rpc", return_value={"status": "error", "cmd": "canary_tripwire", "error": "serial_only"}):
            res = self.bridge.execute_command("canary_tripwire", {"enable": True})
        self.assertFalse(res["ok"])
        self.assertIn("serial_only", res["error"])

    def test_only_allowed_keys_forwarded(self):
        with patch.object(self.bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
            self.assertTrue(self.bridge.execute_command("canary_watch", {"enable": True, "interval_min": 15, "evil": 1})["ok"])
        self.assertEqual(rpc.call_args.args[0], {"cmd": "canary_watch", "enable": True, "interval_min": 15})

    def test_alert_sink_validates_and_never_echoes_key(self):
        res = self.bridge.execute_command("set_alert_sink", {"url": "http://10.0.0.5:8787", "key_hex": "short"})
        self.assertFalse(res["ok"])
        with patch.object(self.bridge, "send_rpc", return_value={"status": "ok", "configured": True, "host": "10.0.0.5", "key_hex": KEY}) as rpc:
            res = self.bridge.execute_command("set_alert_sink", {"url": "http://10.0.0.5:8787", "key_hex": KEY})
        self.assertTrue(res["ok"])
        self.assertEqual(rpc.call_args.args[0]["key_hex"], KEY)
        self.assertNotIn(KEY, json.dumps(res))

    def test_usb_pending_statuses_are_success_and_unsupported_is_error(self):
        with patch.object(self.bridge, "send_rpc", return_value={"status": "pending_confirm", "confirm_on_device": True}):
            self.assertTrue(self.bridge.execute_command("usb_msc_start", {"writable": True})["ok"])
        with patch.object(self.bridge, "send_rpc", return_value={"status": "unsupported", "reason": "usb_tools_build_required"}):
            res = self.bridge.execute_command("usb_msc_start")
        self.assertFalse(res["ok"])
        self.assertIn("usb_tools_build_required", res["error"])

    def test_new_status_objects_merge(self):
        self.bridge._merge_status_fields({"status": "ok", "canary": {"tripwire": {"armed": True}},
                                          "net_tools": {"wg_state": "up"}, "voice_spectrum": {"available": False},
                                          "usb_tools_build": False})
        self.assertTrue(self.bridge.state["canary"]["tripwire"]["armed"])
        self.assertEqual(self.bridge.state["net_tools"]["wg_state"], "up")


if __name__ == "__main__":
    unittest.main()

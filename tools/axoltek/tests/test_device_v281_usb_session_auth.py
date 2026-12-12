# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Device v2.8.1 host side: the bridge's handling of the HTTP /rpc session token issued by the
device pairing server (PIN pairing, token kept in memory only, never logged or returned).

Bridge checks mock urllib / send_rpc. No hardware, serial port or network is touched.
"""
import io
import json
import re
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from axoltek.rf import device_bridge as db  # noqa: E402
from axoltek.rf.device_bridge import AxoltekDeviceBridge  # noqa: E402

TOKEN = "0123456789abcdef0123456789abcdef"


# ------------------------------------------------------------------ bridge behaviour
class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _FakeOpener:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return _FakeResp(json.dumps(reply).encode("utf-8"))


def _wifi_bridge():
    b = AxoltekDeviceBridge(preferred_port="auto", wifi_pair_url="http://192.168.4.1")
    b.transport_mode = "wifi_ap"
    return b


class BridgeWifiTokenTests(unittest.TestCase):
    def test_pin_pairing_stores_token_in_memory_and_sends_it_later(self):
        b = _wifi_bridge()
        opener = _FakeOpener([{"status": "paired", "gui_paired": True, "session_token": TOKEN, "session_ttl_s": 43200},
                              {"status": "ok"}])
        with patch("urllib.request.build_opener", return_value=opener):
            res = b.execute_command("pair_device", {"mode": "wifi_ap", "pin": "123-456"})
            self.assertTrue(res["ok"], res)
            b.send_rpc({"cmd": "ui_input", "input": "select"})
        self.assertNotIn(TOKEN, json.dumps(res))
        self.assertNotIn(TOKEN, json.dumps(b.state))
        first, second = opener.requests
        self.assertIsNone(first.get_header("X-axoltek-session"))
        self.assertEqual(second.get_header("X-axoltek-session"), TOKEN)
        self.assertEqual(json.loads(first.data)["code"], "123456")

    def test_auth_required_401_clears_token_and_is_reported(self):
        b = _wifi_bridge()
        b._wifi_session_token, b._wifi_token_url = TOKEN, "http://192.168.4.1"
        err = urllib.error.HTTPError("http://192.168.4.1/rpc", 401, "Unauthorized", {},
                                     io.BytesIO(b'{"status":"auth_required","reason":"pair_with_pin"}'))
        with patch("urllib.request.build_opener", return_value=_FakeOpener([err])):
            res = b.execute_command("ui_select")
        self.assertFalse(res["ok"])
        self.assertIn("auth_required", res["error"])
        self.assertIsNone(b._wifi_session_token)

    def test_token_is_bound_to_the_url_it_was_issued_for(self):
        b = _wifi_bridge()
        b._wifi_session_token, b._wifi_token_url = TOKEN, "http://192.168.4.1"
        b.wifi_pair_url = "http://10.0.0.9"
        opener = _FakeOpener([{"status": "ok"}])
        with patch("urllib.request.build_opener", return_value=opener):
            b.send_rpc({"cmd": "status"})
        self.assertIsNone(opener.requests[0].get_header("X-axoltek-session"))

    def test_malformed_token_is_ignored(self):
        b = _wifi_bridge()
        with patch.object(b, "send_rpc", return_value={"status": "paired", "gui_paired": True,
                                                       "session_token": "../../evil"}):
            self.assertTrue(b.execute_command("pair_device", {"pin": "123456"})["ok"])
        self.assertIsNone(b._wifi_session_token)

    def test_auto_pair_never_uses_the_http_fallback(self):
        b = _wifi_bridge()
        with patch("urllib.request.build_opener", side_effect=AssertionError("AUTO must not go over HTTP")):
            res = b.execute_command("pair_device", {"mode": "wifi_ap"})
        self.assertFalse(res["ok"])
        self.assertIn("PIN", res["error"])
        b2 = AxoltekDeviceBridge(preferred_port="TEST_ONLY")
        with patch.object(b2, "send_rpc", return_value={"status": "paired", "gui_paired": True}) as rpc:
            self.assertTrue(b2.execute_command("pair_device")["ok"])
        self.assertEqual(rpc.call_args.args[0], {"cmd": "verify_pair_code", "code": "AUTO"})
        self.assertTrue(rpc.call_args.kwargs.get("serial_only"))

    def test_locked_out_is_reported(self):
        b = AxoltekDeviceBridge(preferred_port="TEST_ONLY")
        with patch.object(b, "send_rpc", return_value={"status": "locked_out", "retry_after_s": 60}):
            res = b.execute_command("pair_device", {"pin": "000000"})
        self.assertFalse(res["ok"])
        self.assertIn("locked_out", res["error"])
        self.assertFalse(res["device"]["gui_paired"])


class BridgeUsbSessionTests(unittest.TestCase):
    def test_usb_session_rpcs_are_serial_only(self):
        for action in ("usb_session_start", "usb_session_stop"):
            self.assertIn(action, db.MODULE_RPC_COMMANDS)
            self.assertIn(action, db.MUTATING_SERIAL_ONLY_ACTIONS)
            self.assertTrue(db.module_rpc_is_serial_only(action, {}))

    def test_usb_session_start_forwards_only_mode_and_minutes(self):
        b = AxoltekDeviceBridge(preferred_port="TEST_ONLY")
        with patch.object(b, "send_rpc", return_value={"status": "pending_confirm", "confirm_on_device": True}) as rpc:
            res = b.execute_command("usb_session_start", {"mode": "ncm", "minutes": 10, "confirm": True})
        self.assertTrue(res["ok"])
        self.assertEqual(rpc.call_args.args[0], {"cmd": "usb_session_start", "mode": "ncm", "minutes": 10})
        self.assertTrue(rpc.call_args.kwargs.get("serial_only"))


if __name__ == "__main__":
    unittest.main()

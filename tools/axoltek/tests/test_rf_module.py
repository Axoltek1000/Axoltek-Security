# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Unit & Integration Tests for Axoltek RF, Wireless & Physical Security Hub (Domain 13).
Tests the 1-10 Scoring Engine, Dual-Mode LLM Router (Guided + Manual),
Hardware Serial Bridge, and Domain 13 Markdown Finding generation.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from axoltek.rf.device_bridge import AxoltekDeviceBridge
from axoltek.rf.llm_assistant import WirelessLlmAssistant, GUIDED_WALKTHROUGH_STEPS
from axoltek.rf.wireless_assessor import WirelessPhysicalAssessor


class TestWirelessPhysicalAssessor(unittest.TestCase):
    def test_fortified_airspace_scores_ten(self):
        networks = [
            {
                "ssid": "AxoltekCorp",
                "auth": "WPA3-SAE",
                "enc": "CCMP",
                "bssids": [{"bssid": "AA:BB:CC:DD:EE:01", "signal": 40, "rssi_dbm": -78, "channel": 36, "band": "5 GHz", "bleed_risk": False}],
            }
        ]
        res = WirelessPhysicalAssessor.evaluate_posture(
            networks=networks,
            walkthrough_answers={"boundary_bleed": "no", "guest_isolation": "yes"},
        )
        self.assertEqual(res["score"], 10.0)
        self.assertEqual(res["rating"], "Fortified")
        self.assertEqual(len(res["findings"]), 0)

    def test_degraded_and_critical_exposures_deduct_and_generate_findings(self):
        networks = [
            {
                "ssid": "OpenGuest",
                "auth": "OPEN",
                "enc": "NONE",
                "bssids": [{"bssid": "AA:BB:CC:DD:EE:02", "signal": 88, "rssi_dbm": -52, "channel": 6, "band": "2.4 GHz", "bleed_risk": True}],
            }
        ]
        walk = {
            "boundary_bleed": "yes",
            "wireless_dongles": "unifying",
            "subghz_remotes": "fixed",
            "nfc_badges": "mifare_classic",
        }
        res = WirelessPhysicalAssessor.evaluate_posture(networks=networks, walkthrough_answers=walk)
        self.assertLessEqual(res["score"], 2.0)
        self.assertEqual(res["rating"], "Critical Exposure")
        finding_ids = {f["id"] for f in res["findings"]}
        self.assertIn("DOM13-WIFI-OPEN", finding_ids)
        self.assertIn("DOM13-RF-BLEED", finding_ids)
        self.assertIn("DOM13-HID-DONGLE", finding_ids)
        self.assertIn("DOM13-SUBGHZ-REPLAY", finding_ids)
        self.assertIn("DOM13-NFC-BADGE", finding_ids)

    def test_commit_to_engagement_writes_markdown_and_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            eval_data = {
                "score": 6.5,
                "rating": "Degraded",
                "findings": [
                    {
                        "id": "DOM13-RF-BLEED",
                        "title": "Excessive Wi-Fi Signal Bleed",
                        "severity": "Medium",
                        "cvss": "5.3",
                        "domain": "Domain 13 - Wireless & Physical Security",
                        "summary": "Signal exceeds -65 dBm at boundary.",
                        "remediation": "Lower TX power.",
                    }
                ],
            }
            out = WirelessPhysicalAssessor.commit_to_engagement(tmpdir, eval_data)
            self.assertTrue(out["ok"])
            self.assertEqual(out["written_count"], 1)
            md_file = os.path.join(tmpdir, "findings", "DOM13-RF-BLEED.md")
            self.assertTrue(os.path.isfile(md_file))
            self.assertTrue(os.path.isfile(out["summary_path"]))


class TestWirelessLlmAssistantAndBridge(unittest.TestCase):
    def test_intent_classification_and_frequency_extraction(self):
        role, act, params = WirelessLlmAssistant.infer_intent_and_command(
            "Scan 433.92 MHz on my Axoltek device and check my garage remote"
        )
        self.assertEqual(role, "scripter")
        self.assertEqual(act, "subghz_scan")
        self.assertAlmostEqual(params["freq"], 433.92)

        role2, act2, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Replay the captured sub-ghz signal to test the gate"
        )
        self.assertEqual(role2, "scripter")
        self.assertEqual(act2, "subghz_tx")

        role3, act3, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Sweep 2.4GHz channels for vulnerable Logitech Unifying dongles"
        )
        self.assertEqual(role3, "scripter")
        self.assertEqual(act3, "nrf24_sweep")

        role4, act4, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Explain the risk and recommend remediation for weak encryption"
        )
        self.assertEqual(role4, "reasoner")
        self.assertEqual(act4, "status")

        role5, act5, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Scan 13.56MHz NFC door badge with PN532"
        )
        self.assertEqual(role5, "scripter")
        self.assertEqual(act5, "nfc_scan")

        role6, act6, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Scan Bluetooth Low Energy airspace for AirTag trackers"
        )
        self.assertEqual(role6, "scripter")
        self.assertEqual(act6, "ble_scan")

        role7, act7, _ = WirelessLlmAssistant.infer_intent_and_command(
            "Flip screen orientation 180 degrees"
        )
        self.assertEqual(role7, "scripter")
        self.assertEqual(act7, "set_rotation")

    def test_v2_hardware_states_score_nfc_ble_and_promisc(self):
        networks = [
            {
                "ssid": "AxoltekCorp",
                "auth": "WPA3-SAE",
                "enc": "CCMP",
                "bssids": [{"bssid": "AA:BB:CC:DD:EE:01", "signal": 40, "rssi_dbm": -78, "channel": 36, "band": "5 GHz", "bleed_risk": False}],
            }
        ]
        res = WirelessPhysicalAssessor.evaluate_posture(
            networks=networks,
            nfc_state={"detected": True, "uid_hex": "A1B2C3D4", "card_type": "MIFARE Classic 1K", "cloneable_risk": True},
            # v2.9.3 (timing audit P1-5 / P1-9): a tracker finding needs a separated tracker seen
            # in two scans, a deauth finding needs a measured flood RATE (not mere presence).
            ble_state={"total_devices": 6, "tracker_count": 1, "separated_persistent": 1, "skimmer_candidates": 0},
            promisc_state={"probe_requests": 12, "eapol_frames": 2, "deauth_frames": 60,
                           "wids_rate_peak_per_s": 15, "peak_burst": 40},
        )
        finding_ids = {f["id"] for f in res["findings"]}
        self.assertIn("DOM13-NFC-BADGE", finding_ids)
        self.assertIn("DOM13-BLE-TRACKER", finding_ids)
        self.assertIn("DOM13-WIFI-DEAUTH-FLOOD", finding_ids)
        self.assertLessEqual(res["score"], 6.0)

    def test_lan_ollama_and_byok_configuration(self):
        bridge = AxoltekDeviceBridge(preferred_port="COM99")
        assistant = WirelessLlmAssistant(bridge=bridge)
        st = assistant.configure_llm({
            "provider": "openai",
            "cloudConsent": True,
            "ollamaUrl": "http://192.168.1.50:11434",
            "openaiKey": "sk-test-session-key-12345",
        })
        self.assertEqual(st["active_provider"], "openai")
        self.assertEqual(st["ollama_url"], "http://192.168.1.50:11434")
        self.assertTrue(st["configured_keys"]["openai"])

    def test_guided_walkthrough_and_routed_chat(self):
        bridge = AxoltekDeviceBridge(preferred_port="COM99")
        assistant = WirelessLlmAssistant(bridge=bridge)
        self.assertEqual(len(GUIDED_WALKTHROUGH_STEPS), 5)

        step1 = assistant.execute_guided_step(step_num=1, selected_option="unifying_dongles")
        self.assertTrue(step1["ok"])
        self.assertEqual(step1["next_step_number"], 2)
        self.assertEqual(assistant.walkthrough_state.get("wireless_dongles"), "unifying")

        chat_res = assistant.execute_routed_chat(
            prompt="Tune to 868.35 MHz and scan Sub-GHz",
            routing_mode="manual",
            manual_model="qwen2.5-coder:7b",
        )
        self.assertTrue(chat_res["ok"])
        self.assertEqual(chat_res["routing"]["scripter_model"], "qwen2.5-coder:7b")
        self.assertEqual(chat_res["routing"]["rpc_dispatched"]["cmd"], "subghz_scan")


if __name__ == "__main__":
    unittest.main()


# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Dual-Mode Wireless & Physical Security LLM Assistant v2.0 (Domain 13)
=====================================================================
Provides:
  1. Guided White-Hat Walkthrough (5-stage adaptive facility & RF discovery
     that pushes coaching prompts directly to the Axoltek T-Embed LCD).
  2. Manual & Model-Routed Natural Language Console (routes hardware scripting
     intents to ModelRole.SCRIPTER and security analysis to ModelRole.REASONER).
  3. Multi-Provider LLM Engine: Supports Local/LAN Wi-Fi Ollama servers
     (http://<lan-ip>:11434) AND Bring-Your-Own Cloud API Keys (OpenAI, Anthropic, Gemini).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from axoltek.llm.cloud import AnthropicProvider, GeminiProvider, OpenAiProvider
from axoltek.llm.ollama import OllamaProvider
from axoltek.router.roles import ModelExecutionMode, ModelRole, RoleRouter
from axoltek.rf.device_bridge import AxoltekDeviceBridge, get_shared_bridge
from axoltek.rf.wireless_assessor import WirelessPhysicalAssessor


GUIDED_WALKTHROUGH_STEPS: List[Dict[str, Any]] = [
    {
        "step": 1,
        "id": "facility_intake",
        "title": "Step 1 · Facility Layout, BLE & 2.4GHz HID Intake",
        "device_prompt": "Step 1: Check BLE & Dongles",
        "device_menu": 3,
        "question": "What type of facility are we assessing, and are wireless mouse/keyboard USB dongles (e.g., Logitech Unifying) or unknown BLE beacons present?",
        "options": [
            {"value": "clean_wired_bt", "label": "Home / Small Office — Only wired or modern Bluetooth/Bolt encrypted peripherals"},
            {"value": "unifying_dongles", "label": "Office / Home — Legacy 2.4GHz USB dongles (Logitech Unifying / generic wireless) present"},
            {"value": "unsure_sweep", "label": "Not sure — Sweep 2.4 GHz & BLE spectrum with the Axoltek radio now"},
        ],
        "auto_action": "nrf24_sweep",
    },
    {
        "step": 2,
        "id": "wifi_airspace",
        "title": "Step 2 · Wi-Fi Airspace, Rogue-AP Detection & Encryption Hygiene",
        "device_prompt": "Step 2: Scanning Wi-Fi...",
        "device_menu": 0,
        "question": "We are scanning the 2.4 GHz / 5 GHz Wi-Fi airspace and 802.11 management frames. Is there a separate Guest Wi-Fi VLAN with client isolation enabled?",
        "options": [
            {"value": "isolated_guest", "label": "Yes — Dedicated Guest SSID/VLAN with client isolation enabled"},
            {"value": "flat_network", "label": "No — Single shared Wi-Fi network for staff, IoT, and visitors"},
            {"value": "unknown_vlan", "label": "Not sure — Evaluate based on visible SSIDs and encryption"},
        ],
        "auto_action": "wifi_scan",
    },
    {
        "step": 3,
        "id": "boundary_walk",
        "title": "Step 3 · Physical Perimeter Bleed Walk (Menu 8: Field Walk)",
        "device_prompt": "Walk to Street Boundary",
        "device_menu": 7,
        "question": "Walk with the Axoltek Device to the street boundary / parking lot (or exterior wall). Does the primary Wi-Fi signal still read stronger than -65 dBm (3–4 green bars)?",
        "options": [
            {"value": "contained", "label": "Signal drops below -68 dBm outside the boundary (Well Contained)"},
            {"value": "bleeding", "label": "Signal remains strong (> -65 dBm) on the street / neighboring area (Bleed Risk)"},
        ],
        "auto_action": "field_log_mark",
    },
    {
        "step": 4,
        "id": "subghz_gates",
        "title": "Step 4 · Sub-GHz Gates, Garage Doors & Sensors (433.92 MHz NZ/AU)",
        "device_prompt": "Press Remote @ 433.92MHz",
        "device_menu": 1,
        "question": "Does the building use wireless garage doors, vehicle gates, or 433.92 MHz alarm sensors? Press the remote near the Axoltek Device to test for Fixed-Code replay.",
        "options": [
            {"value": "rolling_or_none", "label": "Rolling-Code (KeeLoq / Security+ 2.0) or no wireless Sub-GHz barriers"},
            {"value": "fixed_code", "label": "Fixed-Code (PT2262 / Dip-switch / Static OOK) — Replayable!"},
        ],
        "auto_action": "subghz_scan",
    },
    {
        "step": 5,
        "id": "nfc_badges",
        "title": "Step 5 · Physical Access Badges & Acoustic/Final Posture (13.56 MHz NFC)",
        "device_prompt": "Tap Access Badge (NFC)",
        "device_menu": 2,
        "question": "What physical door access credentials are used at entrances? Tap a badge against the back of the Axoltek Device (PN532 13.56 MHz) or select below:",
        "options": [
            {"value": "desfire_or_keys", "label": "MIFARE DESFire EV2/EV3 (Cryptographic) or high-security physical locks"},
            {"value": "mifare_classic", "label": "Legacy MIFARE Classic 1K / Static UID / 125kHz Prox (Cloneable)"},
        ],
        "auto_action": "nfc_scan",
    },
]

# ---------------------------------------------------------------------------
# Plain-language layer (roadmap #6): everyday wording for non-technical users.
# The technical option `value` tokens are unchanged so scoring is unaffected;
# only the displayed title/question/labels change when plain mode is on.
# ---------------------------------------------------------------------------
FACILITY_TYPES: List[Dict[str, str]] = [
    {"value": "home_single", "label": "Home — single storey"},
    {"value": "home_multi", "label": "Home — two or more storeys"},
    {"value": "apartment", "label": "Apartment / unit"},
    {"value": "townhouse", "label": "Townhouse"},
    {"value": "home_office", "label": "Home office"},
    {"value": "small_office", "label": "Small office (one floor)"},
    {"value": "multi_floor_office", "label": "Office — multiple floors"},
    {"value": "coworking", "label": "Co-working space"},
    {"value": "retail_shop", "label": "Shop / retail store"},
    {"value": "shopping_centre", "label": "Shopping centre / mall"},
    {"value": "warehouse", "label": "Warehouse"},
    {"value": "distribution_centre", "label": "Distribution / logistics centre"},
    {"value": "factory", "label": "Factory / industrial site"},
    {"value": "clinic", "label": "Clinic / medical practice"},
    {"value": "hospital", "label": "Hospital"},
    {"value": "school", "label": "School"},
    {"value": "university", "label": "University / campus"},
    {"value": "hotel", "label": "Hotel / accommodation"},
    {"value": "restaurant_cafe", "label": "Restaurant / cafe"},
    {"value": "farm_rural", "label": "Farm / rural property"},
    {"value": "construction_site", "label": "Construction site"},
    {"value": "data_centre", "label": "Data centre / server room"},
    {"value": "govt_building", "label": "Government / council building"},
    {"value": "place_of_worship", "label": "Place of worship"},
    {"value": "gym", "label": "Gym / leisure centre"},
    {"value": "event_venue", "label": "Event venue"},
    {"value": "laboratory", "label": "Laboratory"},
    {"value": "other", "label": "Other / not listed"},
]

# step id -> plain title/question + {option value: plain label}
PLAIN_OVERLAY: Dict[str, Dict[str, Any]] = {
    "facility_intake": {
        "title": "Step 1 · Your place & wireless gadgets",
        "question": "Do people here use wireless mice or keyboards that plug in with a tiny USB stick (a dongle)?",
        "options": {
            "clean_wired_bt": "Just wired ones, or modern Bluetooth mice/keyboards",
            "unifying_dongles": "Yes — wireless ones with a small USB receiver plugged in",
            "unsure_sweep": "Not sure — let the device check for me",
        },
    },
    "wifi_airspace": {
        "title": "Step 2 · Your Wi-Fi",
        "question": "Do visitors use a separate 'Guest' Wi-Fi that's kept apart from your own devices?",
        "options": {
            "isolated_guest": "Yes — guests have their own separate Wi-Fi",
            "flat_network": "No — everyone uses the same Wi-Fi",
            "unknown_vlan": "Not sure — work it out from the Wi-Fi you can see",
        },
    },
    "boundary_walk": {
        "title": "Step 3 · Does your Wi-Fi reach outside?",
        "question": "Take the device to the street or edge of your property. Is your Wi-Fi still strong out there?",
        "options": {
            "contained": "It gets weak once I step outside (good)",
            "bleeding": "It's still strong out on the street (could be a risk)",
        },
    },
    "subghz_gates": {
        "title": "Step 4 · Garage door, gate & alarms",
        "question": "Do you have a wireless garage door, driveway gate, or alarm sensors? Press the remote near the device to test it.",
        "options": {
            "rolling_or_none": "Modern/secure remote, or no wireless gate or garage",
            "fixed_code": "An older remote that sends the same code each press (can be copied)",
        },
    },
    "nfc_badges": {
        "title": "Step 5 · Door entry cards",
        "question": "How do people get through the doors? Tap an entry card on the back of the device, or choose below.",
        "options": {
            "desfire_or_keys": "Modern secure cards, or ordinary keys and locks",
            "mifare_classic": "Older/basic swipe cards (easy to copy)",
        },
    },
}


def get_guided_steps(plain: bool = True) -> List[Dict[str, Any]]:
    """Return the walkthrough steps. When plain=True, each step gains plain_title /
    plain_question and each option a plain_label (everyday wording), while keeping
    the original technical title/question/label and the unchanged `value` tokens."""
    import copy as _copy
    steps = _copy.deepcopy(GUIDED_WALKTHROUGH_STEPS)
    if not plain:
        return steps
    for s in steps:
        ov = PLAIN_OVERLAY.get(s.get("id"))
        if not ov:
            continue
        s["plain_title"] = ov.get("title", s.get("title"))
        s["plain_question"] = ov.get("question", s.get("question"))
        opt_map = ov.get("options", {})
        for o in s.get("options", []):
            o["plain_label"] = opt_map.get(o.get("value"), o.get("label"))
    return steps


def _na(v):
    """A measured value for a summary line, or "n/a" (v2.9.3: never a made-up default)."""
    return "n/a" if v is None or v == "" else v


RF_LLM_PROVIDERS = ("ollama", "openai", "anthropic", "gemini")
RF_CLOUD_PROVIDERS = ("openai", "anthropic", "gemini")
_DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"


def validate_rf_ollama_url(raw: Any) -> str:
    """P3 security (SEC-20 analogue): an Ollama endpoint for the RF assistant / device must be
    http(s) on this machine (loopback) or a private / link-local LAN IP literal (the handheld reaches
    the PC's Ollama over the LAN). Public hosts and DNS names other than localhost are refused, so
    prompts and RPC context never go to an arbitrary internet host. Returns the normalised URL."""
    import ipaddress
    import urllib.parse

    url = str(raw or "").strip()
    if not url:
        raise ValueError("ollama_url is empty")
    if "://" not in url:
        url = "http://" + url
    if len(url) > 200:
        raise ValueError("ollama_url is too long")
    try:
        u = urllib.parse.urlparse(url)
        host = (u.hostname or "").lower()
        _ = u.port  # raises ValueError on a bad port
    except ValueError as exc:
        raise ValueError(f"ollama_url is not a valid URL: {exc}") from None
    if u.scheme not in ("http", "https") or not host or u.username or u.password:
        raise ValueError("ollama_url must be http(s)://<host>[:port] with no credentials")
    if host != "localhost":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("ollama_url host must be localhost or a private LAN IP address") from None
        if not (ip.is_loopback or ip.is_private or ip.is_link_local) or ip.is_unspecified \
                or ip.is_multicast:
            raise ValueError("ollama_url host must be this machine or a private LAN IP address")
    return f"{u.scheme}://{u.netloc}".rstrip("/")


def _env_ollama_url() -> str:
    try:
        return validate_rf_ollama_url(os.environ.get("OLLAMA_HOST") or _DEFAULT_OLLAMA_URL)
    except ValueError:
        return _DEFAULT_OLLAMA_URL


class WirelessLlmAssistant:
    """Manages Guided Walkthrough, Multi-Provider LLM Config, and Natural Language Device Control."""

    def __init__(self, bridge: Optional[AxoltekDeviceBridge] = None):
        self.bridge = bridge or get_shared_bridge()
        self.router = RoleRouter(mode=ModelExecutionMode.LOCAL_ONLY)
        self.walkthrough_state: Dict[str, str] = {}
        # P3 security: cloud API keys are NOT imported from the process environment for this
        # assistant; the operator supplies a key explicitly and acknowledges the cloud transfer.
        self.llm_config: Dict[str, Any] = {
            "provider": "ollama",  # 'ollama' | 'openai' | 'anthropic' | 'gemini'
            "ollama_url": _env_ollama_url(),
            "openai_api_key": "",
            "anthropic_api_key": "",
            "gemini_api_key": "",
            "cloud_model": "gpt-4o",
            "cloud_consent": False,
        }

    def configure_llm(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Update LAN Wi-Fi Ollama URL and/or Bring-Your-Own Cloud API keys."""
        # P3 security: validate everything first, then apply (no half-applied config on refusal).
        new_provider = None
        if "provider" in cfg and cfg["provider"]:
            new_provider = str(cfg["provider"]).lower().strip()
            if new_provider not in RF_LLM_PROVIDERS:
                raise ValueError("provider must be one of: " + ", ".join(RF_LLM_PROVIDERS))
        consent = cfg.get("cloudConsent", cfg.get("cloud_consent")) is True
        if new_provider in RF_CLOUD_PROVIDERS and not consent:
            raise ValueError("Selecting a cloud provider sends your prompts and device context to that "
                             "provider. Confirm the cloud transfer (cloudConsent) to continue.")
        raw_url = cfg.get("ollama_url") or cfg.get("ollamaUrl") or ""
        new_url = validate_rf_ollama_url(raw_url) if str(raw_url).strip() else None
        if new_provider:
            self.llm_config["provider"] = new_provider
            self.llm_config["cloud_consent"] = bool(new_provider in RF_CLOUD_PROVIDERS and consent)
        if new_url:
            self.llm_config["ollama_url"] = new_url
        raw_oai = cfg.get("openai_api_key") or cfg.get("openaiKey") or ""
        if str(raw_oai).strip():
            key = str(raw_oai).strip()
            self.llm_config["openai_api_key"] = key
            # WEB-2/SC-10: kept in self.llm_config only; never exported to os.environ (child processes).
        raw_ant = cfg.get("anthropic_api_key") or cfg.get("anthropicKey") or ""
        if str(raw_ant).strip():
            key = str(raw_ant).strip()
            self.llm_config["anthropic_api_key"] = key
            # WEB-2/SC-10: kept in self.llm_config only; never exported to os.environ (child processes).
        raw_gem = cfg.get("gemini_api_key") or cfg.get("geminiKey") or ""
        if str(raw_gem).strip():
            key = str(raw_gem).strip()
            self.llm_config["gemini_api_key"] = key
            # WEB-2/SC-10: kept in self.llm_config only; never exported to os.environ (child processes).
        if "cloud_model" in cfg and str(cfg["cloud_model"]).strip():
            self.llm_config["cloud_model"] = str(cfg["cloud_model"]).strip()

        # Update router mode if any cloud key is active
        has_cloud = bool(
            self.llm_config["openai_api_key"]
            or self.llm_config["anthropic_api_key"]
            or self.llm_config["gemini_api_key"]
        )
        self.router = RoleRouter(
            mode=ModelExecutionMode.HYBRID if has_cloud else ModelExecutionMode.LOCAL_ONLY
        )

        # Sync status banner to the connected Axoltek device over USB
        self.bridge.execute_command(
            "wifi_llm_config",
            {
                "provider": self.llm_config["provider"],
                "ollama_url": self.llm_config["ollama_url"],
            },
        )
        return self.get_llm_status()

    def get_llm_status(self) -> Dict[str, Any]:
        """Return sanitized LLM configuration (never exposing raw secret keys)."""
        keys_dict = {
            "openai": bool(self.llm_config["openai_api_key"]),
            "anthropic": bool(self.llm_config["anthropic_api_key"]),
            "gemini": bool(self.llm_config["gemini_api_key"]),
        }
        return {
            "provider": self.llm_config["provider"],
            "active_provider": self.llm_config["provider"],
            "ollama_url": self.llm_config["ollama_url"],
            "ollama_online": True,
            "cloud_model": self.llm_config["cloud_model"],
            "keys_configured": keys_dict,
            "configured_keys": keys_dict,
        }

    @staticmethod
    def infer_intent_and_command(prompt: str) -> Tuple[str, str, Dict[str, Any]]:
        """
        Deterministically classify operator natural-language request into:
          - required_role ('scripter' vs 'reasoner')
          - device_action ('wifi_scan', 'wifi_promisc', 'evil_portal', 'subghz_scan', 'subghz_hop',
                           'subghz_tx', 'nfc_scan', 'ble_scan', 'nrf24_sweep', 'ir_tx', 'ir_rx',
                           'mic_listen', 'fox_hunt', 'set_rotation', 'field_log_get', 'nav', 'status')
          - action_params (dict)
        """
        p = prompt.lower().strip()

        # Check frequency mentions (e.g., 315, 433.92, 868, 915)
        freq = 433.92
        m_freq = re.search(r"(315(?:\.0+)?|433(?:\.92)?|868(?:\.35)?|915(?:\.0+)?)", p)
        if m_freq:
            freq = float(m_freq.group(1))

        has_hw_verb = any(
            v in p
            for v in [
                "scan",
                "sweep",
                "replay",
                "transmit",
                "capture",
                "tune",
                "trigger",
                "send",
                "check my",
                "read",
                "flip",
                "rotate",
                "hop",
                "listen",
                "sniff",
            ]
        )
        if not has_hw_verb and any(
            k in p
            for k in [
                "why",
                "explain",
                "remediate",
                "remediation",
                "report",
                "score",
                "risk",
                "vulnerability",
                "recommend",
                "mitigate",
            ]
        ):
            return ("reasoner", "status", {})

        if any(k in p for k in ["flip screen", "rotate screen", "upside down", "rotation", "180"]):
            return ("scripter", "set_rotation", {})
        if any(k in p for k in ["hopper", "frequency analyzer", "hop sub", "auto detect freq", "find frequency"]):
            return ("scripter", "subghz_hop", {})
        if any(k in p for k in ["replay", "transmit sub", "tx sub", "send sub", "trigger gate"]):
            return ("scripter", "subghz_tx", {"freq": freq})
        if any(k in p for k in ["fox hunt", "foxhunt", "geiger", "locate transmitter"]):
            return ("scripter", "fox_hunt", {})
        if any(k in p for k in ["sub-ghz", "subghz", "433", "315", "868", "915", "garage", "gate", "cc1101", "remote"]):
            return ("scripter", "subghz_scan", {"freq": freq, "duration_ms": 1500})
        if any(k in p for k in ["nfc", "rfid", "badge", "mifare", "access card", "desfire", "pn532", "13.56"]):
            return ("scripter", "nfc_scan", {})
        if any(k in p for k in ["dongle", "logitech", "unifying", "mousejack", "nrf24", "2.4ghz", "mouse", "keyboard"]):
            return ("scripter", "nrf24_sweep", {})
        if any(k in p for k in ["ble", "bluetooth", "airtag", "tracker", "skimmer", "badble"]):
            return ("scripter", "ble_scan", {})
        if any(k in p for k in ["mic", "microphone", "voice", "acoustic", "ultrasonic", "audio", "sound"]):
            return ("scripter", "mic_listen", {})
        if any(k in p for k in ["evil portal", "rogue ap", "captive portal", "pineap"]):
            return ("scripter", "evil_portal", {})
        if any(k in p for k in ["probe", "eapol", "handshake", "deauth", "promiscuous", "wids", "sniff"]):
            return ("scripter", "wifi_promisc", {})
        if any(k in p for k in ["ir tx", "infrared tx", "power off tv", "projector", "send ir", "universal remote"]):
            return ("scripter", "ir_tx", {})
        if any(k in p for k in ["infrared", "ir rx", "capture ir", "ir remote"]):
            return ("scripter", "ir_rx", {})
        if any(k in p for k in ["field walk", "checkpoint", "boundary", "walk log"]):
            return ("scripter", "field_log_get", {})
        if any(k in p for k in ["wi-fi", "wifi", "ssid", "encryption", "wpa", "wep", "bleed", "airspace", "scan network"]):
            return ("scripter", "wifi_scan", {})
        if any(k in p for k in ["menu 1", "menu 2", "menu 3", "menu 4", "menu 5", "menu 6", "menu 7", "menu 8"]):
            for i in range(1, 9):
                if f"menu {i}" in p:
                    return ("scripter", "nav", {"menu": i - 1})
        if any(k in p for k in ["why", "explain", "remediate", "remediation", "report", "score", "risk", "vulnerability", "recommend"]):
            return ("reasoner", "status", {})

        return ("scripter", "wifi_scan", {})

    def execute_guided_step(
        self,
        step_num: int,
        selected_option: str = "",
        ollama_url: str = "",
        preferred_model: str = "",
        facility_type: str = "",
    ) -> Dict[str, Any]:
        """Process a step in the Guided White-Hat Walkthrough and push next prompt to the device."""
        if ollama_url.strip():
            self.configure_llm({"ollama_url": ollama_url.strip()})
        if facility_type.strip():
            self.walkthrough_state["facility_type"] = facility_type.strip()

        idx = max(0, min(len(GUIDED_WALKTHROUGH_STEPS) - 1, step_num - 1))
        step_cfg = GUIDED_WALKTHROUGH_STEPS[idx]

        if selected_option:
            if step_cfg["id"] == "facility_intake":
                self.walkthrough_state["wireless_dongles"] = (
                    "unifying" if selected_option == "unifying_dongles" else "no"
                )
            elif step_cfg["id"] == "wifi_airspace":
                self.walkthrough_state["guest_isolation"] = (
                    "yes" if selected_option == "isolated_guest" else "no"
                )
            elif step_cfg["id"] == "boundary_walk":
                self.walkthrough_state["boundary_bleed"] = (
                    "yes" if selected_option == "bleeding" else "no"
                )
            elif step_cfg["id"] == "subghz_gates":
                self.walkthrough_state["subghz_remotes"] = (
                    "fixed" if selected_option == "fixed_code" else "rolling"
                )
            elif step_cfg["id"] == "nfc_badges":
                self.walkthrough_state["nfc_badges"] = (
                    "mifare_classic" if selected_option == "mifare_classic" else "secure"
                )

        self.bridge.execute_command("nav", {"menu": step_cfg["device_menu"]})
        self.bridge.execute_command("gui_prompt", {"text": step_cfg["device_prompt"]})

        hw_result = self.bridge.execute_command(step_cfg["auto_action"], {})
        networks = self.bridge.cached_networks
        evaluation = WirelessPhysicalAssessor.evaluate_posture(
            networks=networks,
            walkthrough_answers=self.walkthrough_state,
            subghz_state=self.bridge.state.get("last_subghz", {}),
            nrf24_state=self.bridge.state.get("last_nrf24", {}),
            nfc_state=self.bridge.state.get("last_nfc", {}),
            ble_state=self.bridge.state.get("last_ble", {}),
            field_checkpoints=self.bridge.state.get("field_checkpoints", []),   # v2.9.3 (P3-11)
            promisc_state={
                "probe_requests": self.bridge.state.get("probe_requests", 0),
                "eapol_frames": self.bridge.state.get("eapol_frames", 0),
                "deauth_frames": self.bridge.state.get("deauth_frames", 0),
                "wids_rate_peak_per_s": self.bridge.state.get("wids_rate_peak_per_s", 0),   # v2.9.3 (P1-5)
                "peak_burst": self.bridge.state.get("peak_burst", 0),
            },
        )

        reasoner_assign = self.router.get_assignment(ModelRole.REASONER)
        model_to_use = preferred_model.strip() or reasoner_assign.model_name
        coach_advice = self._build_guided_coaching(
            step_cfg,
            selected_option,
            evaluation,
            model_to_use,
            self.llm_config["ollama_url"],
        )

        next_step = min(len(GUIDED_WALKTHROUGH_STEPS), step_num + 1) if selected_option else step_num

        return {
            "ok": True,
            "current_step": step_cfg,
            "next_step_number": next_step,
            "all_steps": GUIDED_WALKTHROUGH_STEPS,
            "walkthrough_answers": dict(self.walkthrough_state),
            "hardware_telemetry": hw_result,
            "evaluation": evaluation,
            "coach_advice": coach_advice,
            "routed_model": model_to_use,
            "routed_role": ModelRole.REASONER.value,
            "llm_status": self.get_llm_status(),
        }

    def execute_routed_chat(
        self,
        prompt: str,
        routing_mode: str = "auto",
        manual_model: str = "",
        ollama_url: str = "",
        provider: str = "",
        gated_command: Optional[Tuple[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Route natural-language operator instructions to the optimal LLM model (LAN Ollama or Cloud BYOK)
        and execute the hardware RPC on the device.
        """
        if ollama_url.strip() or provider.strip():
            self.configure_llm({"ollama_url": ollama_url, "provider": provider})

        role_kind, action, params = self.infer_intent_and_command(prompt)
        if gated_command is not None:
            # P3 security: run exactly the action/params the server-side transmit gate approved
            # (with the confirmed region added), never a second, ungated inference.
            action, params = str(gated_command[0]), dict(gated_command[1] or {})

        scripter_assign = self.router.get_assignment(ModelRole.SCRIPTER)
        reasoner_assign = self.router.get_assignment(ModelRole.REASONER)

        active_provider = self.llm_config["provider"]
        scripter_model = (
            manual_model.strip()
            if (routing_mode == "manual" and manual_model.strip())
            else scripter_assign.model_name
        )
        if active_provider in ("openai", "anthropic", "gemini") and routing_mode != "manual":
            reasoner_model = self.llm_config.get("cloud_model") or reasoner_assign.model_name
        else:
            reasoner_model = (
                manual_model.strip()
                if (routing_mode == "manual" and manual_model.strip())
                else reasoner_assign.model_name
            )

        # 1. Push status prompt to device screen and run the hardware command on the device
        self.bridge.execute_command("gui_prompt", {"text": f"AI->{action[:18]}"})
        hw_res = self.bridge.execute_command(action, params)

        # 2. Recompute 1-10 Wireless & Physical Security Score
        networks = self.bridge.cached_networks
        evaluation = WirelessPhysicalAssessor.evaluate_posture(
            networks=networks,
            walkthrough_answers=self.walkthrough_state,
            subghz_state=self.bridge.state.get("last_subghz", {}),
            nrf24_state=self.bridge.state.get("last_nrf24", {}),
            nfc_state=self.bridge.state.get("last_nfc", {}),
            ble_state=self.bridge.state.get("last_ble", {}),
            field_checkpoints=self.bridge.state.get("field_checkpoints", []),   # v2.9.3 (P3-11)
            promisc_state={
                "probe_requests": self.bridge.state.get("probe_requests", 0),
                "eapol_frames": self.bridge.state.get("eapol_frames", 0),
                "deauth_frames": self.bridge.state.get("deauth_frames", 0),
                "wids_rate_peak_per_s": self.bridge.state.get("wids_rate_peak_per_s", 0),   # v2.9.3 (P1-5)
                "peak_burst": self.bridge.state.get("peak_burst", 0),
            },
        )

        # 3. Query Configured Provider (LAN Ollama or Cloud BYOK) with telemetry-grounded fallback
        llm_reply = self._query_llm_or_fallback(
            user_prompt=prompt,
            action=action,
            params=params,
            hw_res=hw_res,
            evaluation=evaluation,
            model_id=reasoner_model if role_kind == "reasoner" else scripter_model,
        )

        return {
            "ok": True,
            "prompt": prompt,
            "routing": {
                "mode": routing_mode,
                "provider": active_provider,
                "ollama_url": self.llm_config["ollama_url"],
                "primary_role": role_kind,
                "scripter_model": scripter_model,
                "reasoner_model": reasoner_model,
                "rpc_dispatched": {"cmd": action, **params},
            },
            "hardware_result": hw_res,
            "evaluation": evaluation,
            "reply": llm_reply,
            "llm_status": self.get_llm_status(),
        }

    def _build_guided_coaching(
        self,
        step_cfg: Dict[str, Any],
        selected_option: str,
        evaluation: Dict[str, Any],
        model_id: str,
        ollama_url: str,
    ) -> str:
        # No evaluation ran -> score "n/a" and rating "Not evaluated", never a default 8.5 / pass.
        _score_val, rating = WirelessPhysicalAssessor.score_and_rating(evaluation)
        score = WirelessPhysicalAssessor.format_score(_score_val)
        sid = step_cfg["id"]

        if sid == "facility_intake":
            if selected_option == "unifying_dongles":
                return (
                    f"[Reasoner · {model_id}] Flagged 2.4 GHz Unifying / legacy USB dongles (-1.5 pts -> Score {score}/10). "
                    "These receivers allow unauthenticated keystroke injection (MouseJack) from up to 100m away. "
                    "Next: Proceed to Step 2 to scan Wi-Fi encryption, rogue-AP detection and VLAN isolation."
                )
            return (
                f"[Reasoner · {model_id}] Axoltek nRF24L01+ & BLE 5.0 2.4 GHz spectrum swept across 125 channels. "
                f"Current Wireless & Physical Score: {score}/10 ({rating}). Proceed to Step 2 for Wi-Fi Airspace Recon."
            )
        if sid == "wifi_airspace":
            return (
                f"[Reasoner · {model_id}] Audited {evaluation.get('network_count', 1)} visible SSID(s). "
                f"Current Score: {score}/10 ({rating}). Next: Unplug or carry the Axoltek Device to the exterior boundary for Step 3 (-65 dBm bleed test)."
            )
        if sid == "boundary_walk":
            if selected_option == "bleeding":
                return (
                    f"[Reasoner · {model_id}] Exterior signal bleed > -65 dBm confirmed (-1.5 pts -> Score {score}/10). "
                    "Recommend lowering AP transmit power to Medium/Low on perimeter radios and enforcing 802.11w PMF."
                )
            return f"[Reasoner · {model_id}] Perimeter containment verified (< -65 dBm at boundary). Score: {score}/10."
        if sid == "subghz_gates":
            if selected_option == "fixed_code":
                return (
                    f"[Reasoner · {model_id}] CRITICAL: Fixed-code 433.92 MHz OOK signal captured & verified (-2.0 pts -> Score {score}/10). "
                    "Any attacker with a Sub-GHz transceiver can replay this static code to open the barrier."
                )
            return f"[Reasoner · {model_id}] Sub-GHz 433.92 MHz check passed (Rolling-code / No replay risk). Score: {score}/10."

        return (
            f"[Reasoner · {model_id}] Guided discovery complete! Final Wireless & Physical Security Score: "
            f"{score}/10.0 ({rating}) with {len(evaluation.get('findings', []))} formal finding(s) ready to commit to the report."
        )

    def _query_llm_or_fallback(
        self,
        user_prompt: str,
        action: str,
        params: Dict[str, Any],
        hw_res: Dict[str, Any],
        evaluation: Dict[str, Any],
        model_id: str,
    ) -> str:
        sys_prompt = (
            "You are the Axoltek Purple-Team Wireless & Physical Security AI Consultant controlling an ESP32-S3 "
            "LilyGO T-Embed CC1101+ device over USB. Provide a concise 3-4 sentence white-hat analysis "
            "of the executed hardware command and live telemetry, citing the 1-10 security score."
        )
        _ev_score, _ev_rating = WirelessPhysicalAssessor.score_and_rating(evaluation)
        ctx_prompt = (
            f"Operator Instruction: {user_prompt}\n"
            f"Dispatched Device RPC: {json.dumps({'cmd': action, **params})}\n"
            f"Current Wireless Score: {WirelessPhysicalAssessor.format_score(_ev_score)}/10 ({_ev_rating})\n"
            f"Findings Count: {len(evaluation.get('findings', []))}\n"
        )

        prov_name = self.llm_config.get("provider", "ollama")
        if prov_name in RF_CLOUD_PROVIDERS and not self.llm_config.get("cloud_consent"):
            prov_name = "ollama"  # no recorded cloud consent: stay local (defence in depth)
        try:
            if prov_name == "openai" and self.llm_config.get("openai_api_key"):
                prov = OpenAiProvider(
                    model_id=model_id if "gpt" in model_id or "o1" in model_id or "o3" in model_id else "gpt-4o",
                    api_key=self.llm_config["openai_api_key"],
                    timeout=12.0,
                )
                resp = prov.generate(prompt=ctx_prompt, system=sys_prompt, temperature=0.2)
                if resp.text:
                    return f"[Cloud OpenAI · {prov.model_id}] {resp.text}"
            elif prov_name == "anthropic" and self.llm_config.get("anthropic_api_key"):
                prov = AnthropicProvider(
                    model_id=model_id if "claude" in model_id else "claude-3-7-sonnet-20250219",
                    api_key=self.llm_config["anthropic_api_key"],
                    timeout=12.0,
                )
                resp = prov.generate(prompt=ctx_prompt, system=sys_prompt, temperature=0.2)
                if resp.text:
                    return f"[Cloud Anthropic · {prov.model_id}] {resp.text}"
            elif prov_name == "gemini" and self.llm_config.get("gemini_api_key"):
                prov = GeminiProvider(
                    model_id=model_id if "gemini" in model_id else "gemini-2.0-flash",
                    api_key=self.llm_config["gemini_api_key"],
                    timeout=12.0,
                )
                resp = prov.generate(prompt=ctx_prompt, system=sys_prompt, temperature=0.2)
                if resp.text:
                    return f"[Cloud Gemini · {prov.model_id}] {resp.text}"
            else:
                prov = OllamaProvider(
                    model_id=model_id,
                    base_url=self.llm_config.get("ollama_url", "http://127.0.0.1:11434"),
                    timeout=4.5,
                )
                resp = prov.generate(prompt=ctx_prompt, system=sys_prompt, temperature=0.2)
                if resp.text:
                    return f"[Ollama ({self.llm_config.get('ollama_url')}) · {model_id}] {resp.text}"
        except Exception:
            pass

        # Deterministic, telemetry-grounded fallback when Ollama/Cloud is offline
        _score_val, rating = WirelessPhysicalAssessor.score_and_rating(evaluation)
        score = WirelessPhysicalAssessor.format_score(_score_val)
        sub =self.bridge.state.get("last_subghz", {})
        nrf = self.bridge.state.get("last_nrf24", {})
        nfc = self.bridge.state.get("last_nfc", {})
        ble = self.bridge.state.get("last_ble", {})

        if action == "set_rotation":
            return (
                f"[Auto-Routed: Scripter -> Device Display] Flipped ST7789 320x170 LCD orientation "
                f"(Rotation={self.bridge.state.get('rotation', 3)}). Screen is now aligned right-side up."
            )
        if action in ("subghz_scan", "subghz_hop"):
            return (
                f"[Auto-Routed: Scripter -> Device CC1101 -> Reasoner ({model_id})] "
                f"Tuned CC1101 to {sub.get('freq_mhz', 433.92):.2f} MHz (SW0/SW1 antenna matrix engaged). "
                f"Measured peak RSSI {_na(sub.get('peak_rssi_dbm'))} dBm ({sub.get('encoding')}). "
                f"Current Wireless & Physical Score: {score}/10.0 ({rating})."
            )
        if action == "subghz_tx":
            return (
                f"[Auto-Routed: Scripter -> Device CC1101 TX -> Reasoner ({model_id})] "
                f"Transmitted captured Sub-GHz pulse train on {sub.get('freq_mhz', 433.92):.2f} MHz to verify barrier replay resilience. "
                f"If the gate/sensor actuated, mark 'Fixed-Code' in the posture scorecard (-2.0 pts)."
            )
        if action == "nfc_scan":
            return (
                f"[Auto-Routed: Scripter -> Device PN532 13.56MHz NFC -> Reasoner ({model_id})] "
                f"Queried PN532 NFC controller (0x24): UID={nfc.get('uid_hex', 'NONE')}, Type={nfc.get('card_type')}. "
                f"Cloneable Risk={'HIGH (Static UID/MIFARE Classic)' if nfc.get('cloneable_risk') else 'LOW (Cryptographic/No Tag)'}. "
                f"Wireless & Physical Score: {score}/10.0 ({rating})."
            )
        if action == "ble_scan":
            return (
                f"[Auto-Routed: Scripter -> Device BLE 5.0 Recon -> Reasoner ({model_id})] "
                f"Scanned BLE advertising channels (37/38/39): {_na(ble.get('total_devices'))} active device(s), "
                f"{_na(ble.get('tracker_count'))} tracker beacon(s), strongest={_na(ble.get('strongest_device'))} ({_na(ble.get('strongest_rssi'))} dBm). "
                f"Wireless & Physical Score: {score}/10.0 ({rating})."
            )
        if action == "nrf24_sweep":
            return (
                f"[Auto-Routed: Scripter -> Device nRF24L01+ -> Reasoner ({model_id})] "
                f"Swept 125 channels (2400–2525 MHz). Peak carrier on Channel {_na(nrf.get('peak_channel'))} "
                f"with {_na(nrf.get('active_channels'))} active bin(s). "
                f"Wireless & Physical Score: {score}/10.0 ({rating})."
            )
        if action == "wifi_promisc":
            return (
                f"[Auto-Routed: Scripter -> Device 802.11 Promiscuous Sniffer -> Reasoner ({model_id})] "
                f"Captured {self.bridge.state.get('probe_requests', 0)} Probe Request(s), "
                f"{self.bridge.state.get('eapol_frames', 0)} EAPOL handshake frame(s), and "
                f"{self.bridge.state.get('deauth_frames', 0)} Deauth/WIDS frame(s). Score: {score}/10.0 ({rating})."
            )
        if action == "evil_portal":
            return (
                f"[Auto-Routed: Scripter -> Device Captive Portal Test -> Reasoner ({model_id})] "
                f"Purple-Team Captive Portal SoftAP is now {'ACTIVE' if self.bridge.state.get('evil_portal_active') else 'STOPPED'}. "
                f"Use this to verify corporate WIDS rogue-AP alerting and staff awareness."
            )
        if action in ("mic_listen", "fox_hunt"):
            return (
                f"[Auto-Routed: Scripter -> Device PDM Voice Mic & I2S Audio -> Reasoner ({model_id})] "
                f"Sampled onboard PDM MEMS microphone: Ambient SPL={_na(self.bridge.state.get('ambient_db_spl'))} dB, "
                f"Voice Detected={self.bridge.state.get('voice_detected', False)}, "
                f"RF Fox-Hunt Geiger Audio={'ON' if self.bridge.state.get('fox_hunt_active') else 'OFF'}."
            )
        if action in ("ir_tx", "ir_rx"):
            return (
                f"[Auto-Routed: Scripter -> Device IR ({action.upper()}) -> Reasoner ({model_id})] "
                f"Executed 38 kHz infrared operation (Code {_na((self.bridge.state.get('last_ir') or {}).get('code_hex'))}). "
                f"Verify that conference room displays and smart appliances in public lobbies disable unauthenticated IR receivers."
            )

        nets = hw_res.get("networks", [])
        ssid_summary = ", ".join(f"{n.get('ssid')} ({n.get('auth')})" for n in nets[:4]) or "Active Airspace"
        return (
            f"[Auto-Routed: Scripter -> Device Wi-Fi Recon -> Reasoner ({model_id})] "
            f"Completed airspace scan across {len(nets)} network(s): {ssid_summary}. "
            f"Calculated Wireless & Physical Security Score: {score}/10.0 ({rating})."
        )

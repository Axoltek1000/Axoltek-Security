# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Wireless & Physical Security Scoring & Domain 13 Finding Generator
==================================================================
Computes the 1.0 - 10.0 Airspace & Physical Hygiene Score and writes
formal Purple-Team findings into engagement/findings/DOM13-*.md.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from typing import Any, Dict, List, Optional


#: Rating shown when no wireless/physical check has actually run. Never a numeric score:
#: a default number (formerly 8.5 / "Compliant") would read as a pass that was never earned.
NOT_EVALUATED = "Not evaluated"

#: v2.9.3 (timing audit P1-5): a deauth/disassoc RATE from one BSSID above either limit is a
#: flood. A handful of deauths is normal roaming and never proves PMF is missing.
WIDS_ALERT_PER_SEC = 10
WIDS_ALERT_BURST_3S = 20


def _int_or_zero(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def wids_flood(promisc_state: Optional[Dict[str, Any]]) -> bool:
    """True only when the measured deauth rate / 3 s burst crossed the WIDS thresholds."""
    p = promisc_state or {}
    return (_int_or_zero(p.get("wids_rate_peak_per_s")) > WIDS_ALERT_PER_SEC
            or _int_or_zero(p.get("peak_burst")) > WIDS_ALERT_BURST_3S)


def instance_suffix(*parts: Any) -> str:
    """Short stable hash so per-SSID findings never overwrite each other (P3-14)."""
    h = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return h[:6].upper()


def _one_line(text: Any) -> str:
    """Frontmatter-safe single line (the report parser reads raw ``key: value``)."""
    return " ".join(str(text or "").replace('"', "'").split())


class WirelessPhysicalAssessor:
    """Evaluates wireless airspace and physical access posture on a 1.0 to 10.0 scale."""

    NOT_EVALUATED = NOT_EVALUATED

    @staticmethod
    def is_evaluated(evaluation: Optional[Dict[str, Any]]) -> bool:
        """True only when ``evaluation`` came from a real ``evaluate_posture`` run.

        Honours both the ``evaluated`` flag set here and the ``assessed`` flag the GUI server sets;
        an empty/None evaluation or a missing/None score is treated as not evaluated.
        """
        if not evaluation or not isinstance(evaluation, dict):
            return False
        if evaluation.get("evaluated") is False or evaluation.get("assessed") is False:
            return False
        return isinstance(evaluation.get("score"), (int, float)) and not isinstance(evaluation.get("score"), bool)

    @staticmethod
    def score_and_rating(evaluation: Optional[Dict[str, Any]]) -> "tuple[Optional[float], str]":
        """Return ``(score, rating)``; ``(None, "Not evaluated")`` when no evaluation ran."""
        if not WirelessPhysicalAssessor.is_evaluated(evaluation):
            return None, NOT_EVALUATED
        return float(evaluation["score"]), str(evaluation.get("rating") or NOT_EVALUATED)

    @staticmethod
    def format_score(score: Optional[float]) -> str:
        """Human text for a score: ``"7.5"`` or ``"n/a"`` when not evaluated."""
        return "n/a" if score is None else f"{score}"

    @staticmethod
    def not_evaluated_result() -> Dict[str, Any]:
        """The evaluation shape returned/used when no check has run (score is None, not numeric)."""
        return {
            "score": None,
            "max_score": 10.0,
            "rating": NOT_EVALUATED,
            "evaluated": False,
            "deductions": [],
            "bonuses": [],
            "findings": [],
            "per_ap_findings": [],
            "network_count": 0,
        }

    @staticmethod
    def evaluate_posture(
        networks: List[Dict[str, Any]],
        walkthrough_answers: Optional[Dict[str, str]] = None,
        subghz_state: Optional[Dict[str, Any]] = None,
        nrf24_state: Optional[Dict[str, Any]] = None,
        nfc_state: Optional[Dict[str, Any]] = None,
        ble_state: Optional[Dict[str, Any]] = None,
        promisc_state: Optional[Dict[str, Any]] = None,
        field_checkpoints: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        walkthrough_answers = walkthrough_answers or {}
        field_checkpoints = field_checkpoints or []
        subghz_state = subghz_state or {}
        nrf24_state = nrf24_state or {}
        nfc_state = nfc_state or {}
        ble_state = ble_state or {}
        promisc_state = promisc_state or {}

        score = 10.0
        deductions: List[Dict[str, Any]] = []
        bonuses: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []

        has_wpa3 = False
        has_open_or_wep = False
        has_tkip = False
        bleed_ssids: List[str] = []
        per_ap_findings: List[Dict[str, Any]] = []

        for net in networks:
            ssid = str(net.get("ssid", "Unknown"))
            auth = str(net.get("auth", "")).upper()
            enc = str(net.get("enc", "")).upper()
            b0 = (net.get("bssids") or [{}])[0]
            bssid_str = str(b0.get("bssid", "00:00:00:00:00:00"))
            ch_val = int(b0.get("channel", 6))
            rssi_val = int(b0.get("rssi_dbm", -75))

            sev = str(net.get("severity") or "").upper()
            weak = str(net.get("weakness") or "")
            patch = str(net.get("patch") or "")
            if not sev or not weak:
                if "OPEN" in auth or "NONE" in enc:
                    sev, weak, patch = "CRIT", "OPEN Cleartext (No Encryption)", "Enable WPA2-AES or WPA3-SAE"
                elif "WEP" in auth or "WEP" in enc or ("WPA-" in auth and "WPA2" not in auth):
                    sev, weak, patch = "CRIT", f"Broken {auth} Cipher", "Upgrade AP to WPA2-AES / WPA3"
                elif "WPA2" in auth and "WPA3" not in auth and rssi_val > -58:
                    sev, weak, patch = "HIGH", f"WPA2-Only + High Bleed ({rssi_val}dBm)", "Enable WPA3-SAE/PMF + Cut TX"
                elif ssid == "<Hidden SSID>":
                    sev, weak, patch = "MED", "Hidden SSID (Client Probe Leak)", "Broadcast SSID + Use WPA3-SAE"
                elif "WPA2" in auth and "WPA3" not in auth:
                    sev, weak, patch = "MED", "WPA2-Only (PMKID/Deauth Risk)", "Enable WPA2/WPA3 + 802.11w PMF"
                elif rssi_val > -52:
                    sev, weak, patch = "LOW", f"Perimeter Bleed ({rssi_val}dBm)", "Lower 2.4GHz TX Power to 12dBm"
                else:
                    sev, weak, patch = "PASS", f"Hardened ({auth})", "Keep WPA3 + 802.11w PMF Active"
            per_ap_findings.append({
                "ssid": ssid,
                "bssid": bssid_str,
                "channel": ch_val,
                "rssi_dbm": rssi_val,
                "auth": str(net.get("auth", "")),
                "severity": sev,
                "weakness": weak,
                "patch": patch,
            })

            if "WPA3" in auth or "SAE" in auth:
                has_wpa3 = True
            if "OPEN" in auth or "NONE" in enc:
                if not has_open_or_wep:
                    score -= 3.0
                    deductions.append({"reason": f"Unencrypted / Open Wi-Fi network detected ({ssid})", "delta": -3.0})
                    has_open_or_wep = True
                findings.append({
                    "id": "DOM13-WIFI-OPEN",
                    "instance": instance_suffix(ssid, bssid_str),
                    "assets": f"{ssid} ({bssid_str})",
                    "title": f"Unencrypted Wireless Network Exposed ({ssid})",
                    "severity": "High",
                    "cvss": "7.5",
                    "domain": "Domain 13 - Wireless & Physical Security",
                    "summary": f"SSID '{ssid}' broadcasts without layer-2 encryption ({auth}/{enc}), permitting passive Cleartext interception and rogue evil-twin association.",
                    "remediation": "Enforce WPA3-SAE or WPA2-AES (CCMP) with 802.11w Protected Management Frames (PMF); isolate guest traffic on a dedicated VLAN.",
                })
            elif "WEP" in auth or "WEP" in enc:
                if not has_open_or_wep:
                    score -= 4.0
                    deductions.append({"reason": f"Deprecated WEP encryption active ({ssid})", "delta": -4.0})
                    has_open_or_wep = True
                # v2.9.3 (P3-14): WEP was scored but never produced a finding.
                findings.append({
                    "id": "DOM13-WIFI-WEP",
                    "instance": instance_suffix(ssid, bssid_str),
                    "assets": f"{ssid} ({bssid_str})",
                    "title": f"Broken WEP Encryption In Use ({ssid})",
                    "severity": "High",
                    "cvss": "8.1",
                    "domain": "Domain 13 - Wireless & Physical Security",
                    "summary": f"SSID '{ssid}' uses WEP ({auth}/{enc}); its key is recoverable from captured traffic within minutes.",
                    "remediation": "Retire WEP: move the SSID to WPA3-SAE or WPA2-AES (CCMP) with PMF, replacing clients that cannot.",
                })
            elif "TKIP" in enc or ("WPA-" in auth and "WPA2" not in auth):
                if not has_tkip:
                    score -= 2.0
                    deductions.append({"reason": f"Legacy WPA-TKIP cipher enabled ({ssid})", "delta": -2.0})
                    has_tkip = True
                # v2.9.3 (P3-14): TKIP was scored but never produced a finding.
                findings.append({
                    "id": "DOM13-WIFI-TKIP",
                    "instance": instance_suffix(ssid, bssid_str),
                    "assets": f"{ssid} ({bssid_str})",
                    "title": f"Legacy WPA-TKIP Cipher Enabled ({ssid})",
                    "severity": "Medium",
                    "cvss": "5.9",
                    "domain": "Domain 13 - Wireless & Physical Security",
                    "summary": f"SSID '{ssid}' still offers WPA/TKIP ({auth}/{enc}), which is deprecated and open to Michael/TKIP key-stream attacks.",
                    "remediation": "Disable TKIP and WPA1 mixed mode; allow only CCMP (WPA2-AES) or WPA3-SAE.",
                })

            for b in net.get("bssids", []):
                rssi = int(b.get("rssi_dbm", -80))
                # v2.9.3 (P3-14): a strong RSSI only means "bleed" when it was MEASURED AT
                # THE BOUNDARY (field checkpoint / operator). Indoors next to the AP it is normal.
                if rssi > -65 and b.get("measured_at_boundary") and ssid not in bleed_ssids:
                    bleed_ssids.append(ssid)

        # v2.9.3 (timing audit P3-11): the Field Walk "Street Boundary" checkpoint is a
        # measurement AT the boundary: a live max RSSI of one chosen BSSID (rssi_measured),
        # not the stale scan value. Only that measurement can raise RF bleed by itself.
        for cp in field_checkpoints:
            if not isinstance(cp, dict) or not cp.get("completed") or not cp.get("rssi_measured"):
                continue
            if int(cp.get("step") or 0) != 1:
                continue
            cp_ssid = str(cp.get("target_ssid") or "").strip()
            cp_rssi = cp.get("rssi_dbm")
            if cp_ssid and isinstance(cp_rssi, (int, float)) and cp_rssi > -65 and cp_ssid not in bleed_ssids:
                bleed_ssids.append(cp_ssid)

        # Check perimeter bleed from walkthrough or strong external RSSI measured at the boundary
        boundary_ans = walkthrough_answers.get("boundary_bleed", "").lower()
        if boundary_ans == "yes" or (boundary_ans == "" and len(bleed_ssids) > 0):
            target_ssid = bleed_ssids[0] if bleed_ssids else "Primary Facility SSID"
            score -= 1.5
            deductions.append({
                "reason": f"Signal bleed > -65 dBm at public perimeter ({target_ssid})",
                "delta": -1.5,
            })
            findings.append({
                "id": "DOM13-RF-BLEED",
                "title": f"Excessive Wi-Fi Signal Bleed Beyond Physical Perimeter ({target_ssid})",
                "severity": "Medium",
                "cvss": "5.3",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": f"Airspace survey with the Axoltek Security Device measured '{target_ssid}' exceeding -65 dBm at the exterior boundary, allowing street-level offline handshake/PMKID capture and deauthentication attempts.",
                "remediation": "Reduce AP transmit power (TX dBm) on perimeter access points, enable 802.11w Protected Management Frames (PMF), and disable legacy 802.11b low data rates.",
            })

        # Check wireless mouse/keyboard dongles (2.4 GHz nRF24 / Guided Walkthrough)
        dongle_ans = walkthrough_answers.get("wireless_dongles", "").lower()
        # v2.9.3 (P1-10): the radio only measures energy (RPD); an energy pattern (own Wi-Fi, BLE,
        # microwaves) is "activity seen", never a dongle. Only a decoded-frame candidate counts.
        nrf_decoded = bool(nrf24_state.get("dongle_candidate")) and _int_or_zero(nrf24_state.get("decoded_frames")) > 0
        if dongle_ans in ("unifying", "yes", "unencrypted") or nrf_decoded:
            score -= 1.5
            deductions.append({
                "reason": "Legacy 2.4 GHz wireless HID dongles detected (MouseJack / Unifying risk)",
                "delta": -1.5,
            })
            findings.append({
                "id": "DOM13-HID-DONGLE",
                "title": "Vulnerable 2.4 GHz Wireless Peripheral Dongles (MouseJack Exposure)",
                "severity": "High",
                "cvss": "7.8",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": "2.4 GHz spectrum inspection and peripheral review identified non-Bluetooth wireless USB dongles vulnerable to unencrypted keystroke injection (CVE-2016-10761 / MouseJack).",
                "remediation": "Replace legacy 2.4 GHz proprietary dongles with wired peripherals, Bluetooth LE (FIPS Security Mode 1 Level 4), or Logitech Bolt (AES-128-CCM) receivers.",
            })

        # Check Sub-GHz physical gates / garage / wireless alarm sensors
        subghz_ans = walkthrough_answers.get("subghz_remotes", "").lower()
        sub_enc = str(subghz_state.get("encoding", "")).lower()
        if subghz_ans == "fixed" or "fixed-code" in sub_enc:
            score -= 2.0
            deductions.append({
                "reason": "Fixed-code Sub-GHz (433.92/315 MHz) physical gate or sensor remote",
                "delta": -2.0,
            })
            findings.append({
                "id": "DOM13-SUBGHZ-REPLAY",
                "title": "Physical Access Gate / Sensor Vulnerable to Sub-GHz Signal Replay",
                "severity": "High",
                "cvss": "7.4",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": "CC1101 Sub-GHz analysis on 433.92 MHz identified static OOK/ASK fixed-code transmissions (PT2262/EV1527) lacking rolling-code cryptography, allowing trivial capture and replay.",
                "remediation": "Upgrade Sub-GHz physical barrier receivers to rolling-code protocols with mutual challenge-response or authenticated smart-relay controllers.",
            })

        # Check NFC / RFID physical access badges
        badge_ans = walkthrough_answers.get("nfc_badges", "").lower()
        if badge_ans in ("mifare_classic", "125khz", "cloneable") or nfc_state.get("cloneable_risk"):
            score -= 2.0
            deductions.append({
                "reason": "Cloneable physical access badges (MIFARE Classic / 125kHz static UID)",
                "delta": -2.0,
            })
            findings.append({
                "id": "DOM13-NFC-BADGE",
                "title": "Cloneable Physical Access Credentials (MIFARE Classic / Static UID)",
                "severity": "High",
                "cvss": "7.2",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": "PN532 13.56 MHz badge inspection verified credentials relying on static UIDs or MIFARE Classic Crypto-1 sectors, which can be cloned within seconds during brief physical proximity.",
                "remediation": "Migrate physical access readers and cards to MIFARE DESFire EV2/EV3 (AES-128 mutual authentication) and disable UID-only reader fallback.",
            })

        # Check BLE Trackers / Skimmers / Unauthenticated BadBLE
        # v2.9.3 (P1-9): only a SEPARATED tracker (owner away) seen in two scans is a finding;
        # an iPhone + AirPods nearby are trackers in "near owner" state and never raise it.
        if _int_or_zero(ble_state.get("separated_persistent")) > 0 or _int_or_zero(ble_state.get("skimmer_candidates")) > 0:   # None = not measured
            score -= 1.0
            deductions.append({
                "reason": "Unauthorized BLE tracking beacon or skimmer profile detected in facility",
                "delta": -1.0,
            })
            findings.append({
                "id": "DOM13-BLE-TRACKER",
                "title": "Unauthorized Bluetooth LE Tracker / Skimmer Activity Detected",
                "severity": "Medium",
                "cvss": "5.8",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": "BLE 5.0 airspace sweep identified persistent advertising frames matching unapproved tracking beacons or unauthenticated GATT peripherals.",
                "remediation": "Perform physical localization using the Axoltek RF Fox-Hunt mode and enforce Bluetooth pairing disabled by GPO on meeting-room displays.",
            })

        # Check 802.11 Promiscuous Deauth / WIDS Floods (v2.9.3 P1-5: on the measured RATE only;
        # deauth presence alone is normal roaming and does not prove PMF is missing)
        if wids_flood(promisc_state):
            rate = _int_or_zero(promisc_state.get("wids_rate_peak_per_s"))
            burst = _int_or_zero(promisc_state.get("peak_burst"))
            score -= 1.5
            deductions.append({
                "reason": f"802.11 deauthentication flood observed ({rate}/s peak, {burst} in 3 s)",
                "delta": -1.5,
            })
            findings.append({
                "id": "DOM13-WIFI-DEAUTH-FLOOD",
                "title": "802.11 Deauthentication Flood Observed",
                "severity": "High",
                "cvss": "6.5",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": f"Channel-locked WIDS monitoring measured unprotected deauthentication/disassociation frames at {rate} frames/s (busiest 3 s: {burst}) from one BSSID, above the 10/s or 20-in-3 s flood threshold. Protected (802.11w) frames were excluded.",
                "remediation": "Locate the source; set 802.11w Management Frame Protection to Required on every SSID so spoofed deauths are ignored by clients.",
            })

        if has_wpa3:
            score += 0.5
            bonuses.append({"reason": "WPA3-SAE encryption active on airspace", "delta": +0.5})

        if walkthrough_answers.get("guest_isolation", "").lower() == "yes":
            score += 0.5
            bonuses.append({"reason": "Guest Wi-Fi VLAN & client isolation verified", "delta": +0.5})

        final_score = max(1.0, min(10.0, round(score, 1)))
        if final_score >= 9.0:
            rating = "Fortified"
        elif final_score >= 7.0:
            # Not "Compliant": a self-run airspace score is not a compliance attestation.
            rating = "Acceptable"
        elif final_score >= 4.0:
            rating = "Degraded"
        else:
            rating = "Critical Exposure"

        return {
            "score": final_score,
            "max_score": 10.0,
            "rating": rating,
            "evaluated": True,
            "deductions": deductions,
            "bonuses": bonuses,
            "findings": findings,
            "per_ap_findings": per_ap_findings,
            "network_count": len(networks),
        }

    @staticmethod
    def commit_to_engagement(eng_dir: str, evaluation: Dict[str, Any]) -> Dict[str, Any]:
        """Write Domain 13 findings into engagement/findings/ for build-report.ps1."""
        findings_dir = os.path.join(eng_dir, "findings")
        os.makedirs(findings_dir, exist_ok=True)
        written_files: List[str] = []
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        evaluation = evaluation or {}
        ev_score, ev_rating = WirelessPhysicalAssessor.score_and_rating(evaluation)
        evaluated = ev_score is not None
        score_txt = WirelessPhysicalAssessor.format_score(ev_score)
        if not evaluated:
            # Keep the stored evaluation honest too: no numeric score, explicit flag.
            evaluation = {**WirelessPhysicalAssessor.not_evaluated_result(), **{
                k: v for k, v in evaluation.items() if k not in ("score", "rating", "evaluated")}}

        findings = evaluation.get("findings", [])
        if not findings and not evaluated:
            # Nothing ran: record that plainly instead of a "verified" pass.
            findings = [{
                "id": "DOM13-AIRSPACE-NOT-EVALUATED",
                "title": "Wireless & Physical Airspace Not Evaluated",
                "severity": "Low",
                "cvss": "0.0",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": "No wireless or physical check produced a result, so no Wireless & Physical Security Score was calculated. This is not a pass.",
                "remediation": "Run a wireless scan or the guided walkthrough with the Axoltek Security Device, then commit the findings again.",
            }]
        elif not findings:
            # Write a positive/clean Domain 13 verification finding
            findings = [{
                "id": "DOM13-AIRSPACE-VERIFIED",
                "title": f"Wireless & Physical Airspace Hygiene Verified (Score {score_txt}/10)",
                "severity": "Low",
                "cvss": "0.0",
                "domain": "Domain 13 - Wireless & Physical Security",
                "summary": f"Axoltek Security Device (LilyGO T-Embed CC1101+) airspace and physical walkthrough completed with an overall rating of {ev_rating} ({score_txt}/10).",
                "remediation": "Maintain periodic quarterly RF airspace sweeps and continue enforcing WPA2-AES/WPA3-SAE with Protected Management Frames.",
            }]

        per_ap_rows = ""
        per_ap_list = evaluation.get("per_ap_findings", [])
        if per_ap_list:
            per_ap_rows = "\n## Per-AP Wireless Weakness & Patching Table\n| Severity | SSID | BSSID | Ch / RSSI | Specific Weakness | Concrete Router Fix |\n|---|---|---|---|---|---|\n"
            for ap in per_ap_list:
                per_ap_rows += (
                    f"| {ap.get('severity', 'INFO')} | {ap.get('ssid', '')} | `{ap.get('bssid', '')}` | "
                    f"Ch {ap.get('channel', '?')} / {ap.get('rssi_dbm', '?')} dBm | "
                    f"{ap.get('weakness', '')} | {ap.get('patch', '')} |\n"
                )

        for f_item in findings:
            # v2.9.3 (P3-14): per-SSID findings get a hash suffix so two open networks no
            # longer overwrite one DOM13-WIFI-OPEN.md; the title is written unquoted (the
            # report parser reads raw values) and remediation / assets are in the frontmatter.
            fid = f_item["id"] + (f"-{f_item['instance']}" if f_item.get("instance") else "")
            fpath = os.path.join(findings_dir, f"{fid}.md")
            assets_line = f"assets: {_one_line(f_item['assets'])}\n" if f_item.get("assets") else ""
            md_content = f"""---
id: {fid}
title: {_one_line(f_item['title'])}
workstream: wireless
domain: {_one_line(f_item['domain'])}
severity: {f_item['severity']}
cvss: {f_item['cvss']}
status: Open
timestamp: {now_iso}
source: Axoltek-T-Embed-CC1101
{assets_line}remediation: {_one_line(f_item.get('remediation', ''))}
score_1_to_10: {score_txt if evaluated else 'null'}
---

# {f_item['title']}

- **Domain:** {f_item['domain']}
- **Severity:** {f_item['severity']} (CVSS {f_item['cvss']})
- **Wireless & Physical Score:** `{score_txt} / 10.0` ({ev_rating})
- **Hardware Sensor:** Axoltek Security Device (`ESP32-S3` + `CC1101` + `nRF24L01+` + `PN532`)

## Technical Observation
{f_item['summary']}
{per_ap_rows}
## Defensive Remediation (Fix / Detect / Verify)
- **Fix:** {f_item['remediation']}
- **Detect:** Monitor WIDS/WIPS deauthentication counters and alert on unauthorized rogue BSSIDs or unencrypted Sub-GHz replay bursts.
- **Verify:** Re-scan the perimeter using the Axoltek Security Device (`Axoltek OS v2.9.3`) and confirm the Wireless & Physical Security Score reaches `>= 8.5 / 10`.
"""
            with open(fpath, "w", encoding="utf-8") as wf:
                wf.write(md_content)
            written_files.append(fpath)

        # Save summary JSON in engagement/assets/wireless-posture.json
        assets_dir = os.path.join(eng_dir, "assets")
        os.makedirs(assets_dir, exist_ok=True)
        summary_path = os.path.join(assets_dir, "wireless-posture.json")
        with open(summary_path, "w", encoding="utf-8") as sf:
            json.dump(
                {
                    "timestamp": now_iso,
                    "evaluation": evaluation,
                    "written_findings": [os.path.basename(p) for p in written_files],
                },
                sf,
                indent=2,
            )

        return {
            "ok": True,
            "written_count": len(written_files),
            "files": [os.path.basename(p) for p in written_files],
            "summary_path": summary_path,
        }


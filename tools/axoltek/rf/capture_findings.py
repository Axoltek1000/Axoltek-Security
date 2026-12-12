# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Turn Axoltek device capture analyses (firmware v2.9, R4) into engagement findings.

The handheld writes one structured analysis per analysed capture (sub-GHz remote, infrared remote,
NFC card): a verdict, a severity (High / Medium / Low / Info), a remediation and, as evidence, a
HASH of the pulse timings (never the raw signal) or, for NFC, the card type and a yes/no
default-key flag (never the key bytes).

This module maps those records onto the platform's finding format (``findings/F-*.md`` with
``key: value`` front matter, read by ``axoltek.report.model.parse_finding_markdown``) and the
platform severity model (Critical / High / Medium / Low / Info). The device's verdict sets the
severity; no CVSS vector is invented for it (``cvss: n/a``), so the report uses that severity.

Everything that came from the device is treated as untrusted text: control characters and line
breaks are removed (a value can never start a new front-matter key), lengths are capped, and the
NFC card UID is masked to its last 4 hex digits.
"""
from __future__ import annotations

import datetime
import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Optional

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
DOMAIN = "Domain 13 - Wireless & Physical Security"
SOURCE = "Axoltek-T-Embed-CC1101"
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f  ]+")


def clean_text(value: Any, limit: int = 300) -> str:
    """One line of plain text from an untrusted device value."""
    s = _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()
    s = re.sub(r"\s{2,}", " ", s)
    return s[:limit]


def normalise_severity(value: Any) -> str:
    """Map a device severity onto the platform model; anything unknown becomes Info."""
    s = clean_text(value, 20).lower()
    for sev in SEVERITY_ORDER:
        if s == sev.lower():
            return sev
    if s in ("informational", "none"):
        return "Info"
    return "Info"


def _safe_token(value: Any, limit: int = 24) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", str(value or ""))[:limit]


def mask_uid(uid: Any) -> str:
    hexes = re.sub(r"[^0-9A-Fa-f]", "", str(uid or "")).upper()
    if not hexes:
        return "unknown"
    return "****" + hexes[-4:] if len(hexes) > 4 else "****"


def finding_id(analysis: Dict[str, Any]) -> str:
    """Stable id per device record, so committing the same analysis twice overwrites, never duplicates.

    v2.9.3 (timing audit 1c): NFC findings are keyed by the card (masked UID + a digest of the full
    UID), so a read and a later key audit of the same card update ONE finding instead of two."""
    typ = _safe_token(analysis.get("type"), 8).upper() or "CAP"
    if typ == "NFC" and _safe_token(analysis.get("uid_hex"), 32):
        uid = _safe_token(analysis.get("uid_hex"), 32).upper()
        return f"F-RF-NFC-{uid[-4:]}-{hashlib.sha256(uid.encode('utf-8')).hexdigest()[:6]}"
    aid = _safe_token(analysis.get("id"), 16) or "X"
    # The device numbers records per boot, so the id alone can repeat after a restart: a short
    # digest of the record's own fields keeps different captures apart and the same one stable.
    basis = "|".join(clean_text(analysis.get(k), 80) for k in
                     ("type", "id", "ts_ms", "verdict", "evidence_timings_hash", "freq_mhz", "card_type",
                      "uid_hex", "protocol"))
    return f"F-RF-{typ}-{aid}-{hashlib.sha256(basis.encode('utf-8')).hexdigest()[:6]}"


def _freq_text(analysis: Dict[str, Any]) -> str:
    try:
        return f"{float(analysis.get('freq_mhz')):.2f} MHz"
    except (TypeError, ValueError):
        return "unknown frequency"


# v2.9.3 (timing audit 1c): every timed run on the device writes a record. type -> (label, how to verify)
_RUN_TYPES: Dict[str, tuple] = {
    "wifi_scan": ("Wi-Fi access point scan", "Repeat Wi-Fi > 1. Scan & Inspect APs and compare the AP list."),
    "wifi_sniff": ("Probe / EAPOL sniff", "Repeat Wi-Fi > 2. Probe/EAPOL Sniff on the AP's channel."),
    "wids": ("Deauth / WIDS check", "Repeat Wi-Fi > 4. Deauth/WIDS Check for the full window."),
    "portal": ("Captive portal awareness test", "Re-run the portal test after awareness training."),
    "lan": ("LAN device sweep", "Repeat the LAN sweep and compare against the saved baseline."),
    "netdiag": ("Network diagnostics", "Repeat Wi-Fi > 9. Net Diagnostics from the same spot."),
    "wg": ("WireGuard tunnel check", "Repeat the WireGuard check and confirm a recent handshake."),
    "subghz_activity": ("Sub-GHz band activity sweep", "Repeat the frequency hopper near the suspected source."),
    "ble": ("BLE airspace scan", "Repeat the BLE scan twice; a tracker that persists across both is real."),
    "nrf24": ("2.4 GHz nRF24 activity sweep", "Energy only: confirm any dongle with a decoding tool before acting."),
    "ble_hid": ("BLE HID posture scan", "Confirm hosts refuse unauthenticated BLE keyboard pairing."),
    "usb": ("USB lockout check", "Repeat the USB lockout check on the locked workstation."),
    "selftest": ("Hardware self-test", "Run Settings > Hardware Self-Test again after a fix."),
    "audio": ("Acoustic level measurement", "Repeat the measurement at the same spot (uncalibrated dB)."),
    "llm": ("Local AI advisor query", "Repeat the query once Ollama is reachable."),
    "field_checkpoint": ("Field walk checkpoint", "Re-measure at the same checkpoint and compare."),
    # v2.9.3 (timing audit P2-7): written ONLY when the operator confirmed the target reacted.
    "ir_tx": ("Infrared control test (operator confirmed)",
              "Repeat the IR test from a public area and confirm whether the equipment still reacts."),
    # v2.9.3: IR teach & test (capture 2-3 presses, replay variants, operator answers on the device).
    "ir_teach": ("Infrared teach & test (replay check)",
                 "Run 5. Infrared > 1. Capture IR Remote > Teach & Test again and confirm whether a variant still works."),
}

_RUN_FACT_KEYS: Dict[str, tuple] = {
    "wifi_scan": ("ap_count", "open_count", "wep_count", "wpa_tkip_count", "wpa3_count"),
    "wifi_sniff": ("probe_requests", "eapol_frames", "deauth_frames", "beacon_frames"),
    "wids": ("deauth_frames", "beacon_frames"),
    "lan": ("hosts", "new_devices", "arp_spoof", "passes"),
    "netdiag": ("gw_recv", "gw_avg_ms", "net_recv", "dns_ms", "dl_kbps"),
    "wg": ("state", "peer_up", "handshake_age_s"),
    "subghz_activity": ("peak_rssi_dbm", "dwell_ms", "passes"),
    "ble": ("total_devices", "tracker_count", "hid_devices", "strongest_rssi"),
    "ble_hid": ("total_devices", "hid_devices"),
    "nrf24": ("peak_channel", "active_channels", "passes"),
    "selftest": ("passed", "total", "failed_parts", "speaker_loopback"),
    "audio": ("leq_dba", "lmax_dba", "lmin_dba", "unit", "max_db_spl", "samples"),   # v2.9.3 (P2-5)
    "field_checkpoint": ("checkpoint", "target_ssid", "wifi_rssi", "rssi_measured", "subghz_peak_dbm"),   # P3-11
    "ir_tx": ("item", "protocols", "codes_sent"),
    "ir_teach": ("protocol", "captures", "consistency", "attempts", "variants_total", "working_variant"),
}


def _duration_text(analysis: Dict[str, Any]) -> str:
    try:
        ms = int(analysis.get("duration_ms"))
    except (TypeError, ValueError):
        return "an unknown time"
    return f"{ms / 1000.0:.1f} s"


def _run_facts(typ: str, a: Dict[str, Any]) -> str:
    """A short, factual sentence from the record's measured counters (device text is cleaned)."""
    parts = [f"{k.replace('_', ' ')} {clean_text(a.get(k), 24)}" for k in _RUN_FACT_KEYS.get(typ, ())
             if a.get(k) is not None]
    return ("Measured: " + ", ".join(parts) + ".") if parts else ""


# v2.9.5 review: Smart Home Assist device records (not captures). They go to the engagement's
# home-assist log (report model "home_assist"), never through the generic capture-verdict branch.
HOME_RECORD_TYPES = frozenset({"tx_region", "homefs"})


def _home_record_finding(typ: str, a: Dict[str, Any], outcome: str, severity: str, remediation: str,
                         rec_id: str) -> Dict[str, str]:
    """Preview / finding fields for a tx_region or homefs device record (no capture verdict)."""
    if typ == "tx_region":
        old = _safe_token(a.get("old_region"), 4).upper() or "?"
        new = _safe_token(a.get("new_region"), 4).upper() or "?"
        title = f"Transmit region changed {old} -> {new}"
        description = ("The handheld's transmit region was changed over USB serial with the typed region name "
                       "and a physical press on the device.")
        asset = "Axoltek handheld transmit region"
        verify = "Open Smart Home > region on the device (or home_info) and confirm the region is the home country."
    else:
        state = clean_text(a.get("state"), 24) or "unknown"
        title = f"Home storage (homefs) formatted on the device (state {state})"
        description = ("The home storage partition was formatted after a typed request over USB serial and a "
                       "physical press. Saved remotes were re-written from the device's memory.")
        asset = "Axoltek handheld home storage"
        verify = "Run home_info and confirm homefs is OK and the saved remotes are listed."
    not_evaluated = outcome in ("STOPPED", "ERROR")
    fid = "F-RF-HOME-" + (_safe_token(rec_id, 24).upper() or "REC")
    return {
        "id": fid,
        "evaluated": "false" if not_evaluated else "",
        "evidence_only": "true" if (not not_evaluated and severity == "Info") else "",
        "title": clean_text(title, 200),
        "severity": severity,
        "severity_rationale": "Set by the device: Info when the region is the home country, else Medium.",
        "cvss": "n/a (device configuration record)",
        "workstream": "wireless",
        "domain": DOMAIN,
        "assets": clean_text(asset, 160),
        "status": "Open",
        "source": SOURCE,
        "check_id": f"axoltek.home.{typ}",
        "asset_key": f"home:{typ}",
        "description": clean_text(description, 900),
        "evidence": clean_text(f"Axoltek device record {rec_id} ({typ})", 300),
        "attack_path": "",
        "remediation": remediation,
        "verification_steps": clean_text(verify, 300),
        "owner": "Device owner",
        "effort": "Low",
    }


# v2.9.8 R1: library categories -> plain words for the report.
_SWEEP_CLASS_NAMES = {"tv": "TV", "projector": "projector", "av": "soundbar / AV receiver", "stb": "set-top box",
                      "climate_off": "heat pump / air conditioner", "fan": "fan", "light": "LED light",
                      "purifier": "air purifier"}


def analysis_to_finding(analysis: Dict[str, Any]) -> Dict[str, str]:
    """Return the finding fields for one device analysis record."""
    if not isinstance(analysis, dict):
        raise ValueError("analysis must be an object")
    typ = clean_text(analysis.get("type"), 16).lower()
    outcome = clean_text(analysis.get("outcome"), 16).upper()
    verdict = clean_text(analysis.get("verdict"), 32).upper() or ("NOT EVALUATED" if outcome == "ERROR" else "UNKNOWN")
    severity = normalise_severity(analysis.get("severity"))
    remediation = clean_text(analysis.get("remediation"), 400) or "Review the capture with the device owner."
    evidence_hash = _safe_token(analysis.get("evidence_timings_hash"), 16).lower()
    rec_id = clean_text(analysis.get("id"), 40) or "unnamed"

    if typ in HOME_RECORD_TYPES:
        return _home_record_finding(typ, analysis, outcome, severity, remediation, rec_id)
    if typ in ("home_find", "home_sweep"):
        # v2.9.6 review: a Find-my-code session is only evaluated when a code was bound (YES) or every
        # candidate was answered NO. A stopped / failed session (also from 2.9.6 builds that wrote
        # NOT-REPRODUCED without an outcome) is NOT EVALUATED.
        result = clean_text(analysis.get("result"), 24).lower()
        if result not in ("bound", "not_found"):
            outcome = "STOPPED"

    if typ == "subghz":
        freq = _freq_text(analysis)
        presses = clean_text(analysis.get("presses"), 4) or "?"
        protocol = clean_text(analysis.get("protocol"), 60) or "unknown encoding"
        titles = {
            "FIXED": f"Sub-GHz remote sends the same fixed code every press ({freq}): it can be copied and replayed",
            "ROLLING": f"Sub-GHz remote uses a rolling code ({freq})",
        }
        title = titles.get(verdict, f"Sub-GHz remote code type could not be determined ({freq})")
        asset = f"Sub-GHz remote control at {freq}"
        description = (f"The Axoltek handheld captured {presses} press(es) of a sub-GHz remote control at {freq} "
                       f"({protocol}) and classified it as {verdict}. A fixed code is the same every time, so anyone "
                       f"who records one press can replay it; a rolling code changes every press.")
        attack_path = ("Attacker records one button press from nearby, then replays it to open or disarm the "
                       "receiver (gate, garage, alarm, socket)." if verdict == "FIXED" else "")
        verify = ("Capture 2-3 presses of the same button again with the Axoltek device (Sub-GHz > 3. Capture "
                  "Remote) and confirm the verdict is ROLLING.")
    elif typ == "nfc":
        card = clean_text(analysis.get("card_type"), 60) or "unknown card"
        default_keys = analysis.get("default_key_found") is True
        titles = {
            "DEFAULT-KEYS": f"NFC card accepts factory-default MIFARE keys ({card}): it can be read and cloned",
            "CLONEABLE": f"NFC card can be cloned from its UID ({card})",
            "HARDENED": f"NFC card uses strong cryptography ({card})",
        }
        title = titles.get(verdict, f"NFC card security could not be determined ({card})")
        asset = f"NFC card {mask_uid(analysis.get('uid_hex'))} ({card})"
        description = (f"The Axoltek handheld read a 13.56 MHz card ({card}, SAK {clean_text(analysis.get('sak'), 8) or '?'}, "
                       f"ATQA {clean_text(analysis.get('atqa'), 8) or '?'}) and classified it as {verdict}. "
                       f"Default keys found: {'yes' if default_keys else 'no'}. Cards that rely on the UID alone, "
                       f"or that keep factory keys, can be copied with cheap tools.")
        coverage = clean_text(analysis.get("key_audit_coverage"), 60)
        if coverage:
            # v2.9.3 (timing audit P3-8): "rejected" covers only what was tried.
            description += f" Key audit coverage: {coverage}; untested keys and sectors are not cleared by it."
        attack_path = ("Attacker briefly reads the card (for example in a queue), then writes the UID or data to "
                       "a blank card to get the same access." if severity in ("Critical", "High", "Medium") else "")
        verify = ("Read the replacement card with the Axoltek device (NFC > 1. Capture NFC Badge, then "
                  "2. MIFARE Key Audit) and confirm the verdict is HARDENED.")
    elif typ == "ir":
        protocol = clean_text(analysis.get("protocol"), 40) or "raw"
        title = f"Infrared remote is unauthenticated and can be copied ({protocol})"
        asset = f"Infrared remote control ({protocol})"
        description = ("The Axoltek handheld captured an infrared remote-control code. Infrared has no "
                       "authentication by design, so any copied code works. This matters only where IR controls "
                       "security-relevant equipment (alarms, door releases, meeting-room displays, air conditioning).")
        attack_path = ""
        verify = "Confirm which equipment the remote controls and whether it can be operated without authorisation."
    elif typ == "ir_teach" and outcome != "STOPPED":
        # v2.9.3: the operator saw (YES) or did not see (all variants NO) the equipment react.
        label, verify = _RUN_TYPES[typ]
        protocol = clean_text(analysis.get("protocol"), 40) or "raw"
        cls = clean_text(analysis.get("device_class"), 16).lower() or "consumer"
        what = {"access": "door / gate / access-control equipment", "alarm": "alarm / security equipment"}.get(
            cls, "consumer equipment (TV or similar)")
        consistency = clean_text(analysis.get("consistency"), 20) or "unknown"
        attempts = clean_text(analysis.get("attempts"), 4) or "?"
        if verdict.startswith("REPLAYABLE"):
            variant = clean_text(analysis.get("working_variant"), 40) or "a replay variant"
            title = f"Infrared control can be copied and replayed: no rolling code or authentication ({protocol})"
            description = (f"The Axoltek handheld captured the same infrared button {clean_text(analysis.get('captures'), 2) or '?'} "
                           f"times (consistency: {consistency}) and replayed it; the operator confirmed on the device "
                           f"that the {what} responded to variant '{variant}' after {attempts} attempt(s). Infrared "
                           "remotes have no rolling code or authentication, so anyone with line of sight can do the same.")
            attack_path = ("Attacker records one button press (or uses a universal remote) and replays it from line of "
                           "sight to operate the equipment." if cls in ("access", "alarm") else "")
        else:
            title = f"Infrared replay could not be reproduced ({protocol}, {attempts} attempt(s))"
            description = (f"The Axoltek handheld tried {attempts} replay variant(s) of a captured infrared button "
                           f"(consistency: {consistency}) and the operator saw no response from the {what}. "
                           "This is not proof that the equipment resists replay (aim, distance or carrier may differ).")
            attack_path = ""
        asset = f"Infrared-controlled {what} ({protocol})"
    elif typ == "home_sweep":
        # v2.9.8 R1: a category power sweep (one press starts it; the brand that worked is found and
        # bound on the device). Bound = Info finding naming the brand; all-NO = not reproduced.
        cls = _SWEEP_CLASS_NAMES.get(clean_text(analysis.get("class"), 16).lower(), "appliance")
        brand = clean_text(analysis.get("brand"), 32)
        label = clean_text(analysis.get("set_label"), 40)
        sent = clean_text(analysis.get("sent"), 5) or "?"
        steps = clean_text(analysis.get("steps"), 5) or "?"
        # v2.9.8 review: "WHICH ONE?" re-sends are counted apart (older records folded them into "sent").
        resends = clean_text(analysis.get("resends"), 5)
        resend_txt = f" plus {resends} single re-send(s) on the device" if resends and resends != "0" else ""
        asset = f"Infrared-controlled {cls}" + (f" ({brand})" if brand else "")
        verify = ("Open Infrared > Universal Remote > My remotes on the device, open the bound remote and press its "
                  "Power (or OFF) button from outside the room (for example through a window) to confirm the reach.")
        if verdict == "IR-CONTROLLABLE":
            title = f"Infrared-controlled {cls} accepts commands from anyone with line of sight ({brand or label})"
            description = (f"The Axoltek universal-remote power sweep sent {sent} of {steps} library power codes"
                           f"{resend_txt} (started by a physical press on the device), and the operator confirmed on "
                           f"the device "
                           f"that the {cls} reacted to the {label or brand} code, which was then saved as a remote. "
                           "Infrared has no authentication: anyone with line of sight, including through a window, "
                           "can control it with a cheap universal remote.")
        else:
            title = f"Universal-remote power sweep: no code made the {cls} react"
            description = (f"The power sweep sent {sent} of {steps} library codes{resend_txt} and the operator "
                           f"answered NO. This "
                           f"is not proof that the {cls} resists infrared control (aim, distance or an unlisted code "
                           "set may differ).")
        attack_path = ""
    elif typ == "home_find":
        raw_cls = clean_text(analysis.get("class"), 16).lower()
        cls = _SWEEP_CLASS_NAMES.get(raw_cls, raw_cls or "appliance")   # v2.9.8 review: plain words
        brand = clean_text(analysis.get("brand"), 24) or "any brand"
        set_id = clean_text(analysis.get("set_id"), 40)
        sends = clean_text(analysis.get("sends"), 4) or "?"
        asset = f"Infrared-controlled {cls} ({brand}" + (f", set {set_id})" if set_id else ")")
        verify = ("Open Infrared > Universal Remote > My remotes (or Infrared > Home Remotes) on the device, open "
                  "the bound remote and press its Power (or OFF) button from outside the room (for example through "
                  "a window) to confirm the reach.")
        if verdict == "IR-CONTROLLABLE":
            title = f"Infrared-controlled {cls} accepts commands from anyone with line of sight ({brand})"
            description = (f"Find my code on the Axoltek handheld sent built-in candidate codes ({sends} send(s), each "
                           f"after a physical press) and the operator confirmed on the device that the {cls} reacted. "
                           "Infrared has no authentication: anyone with line of sight, including through a window, "
                           "can control it with a cheap universal remote.")
        else:
            title = f"Find my code: no candidate code made the {cls} react ({brand})"
            description = (f"Find my code sent {sends} candidate code(s) and the operator answered NO to each. This is "
                           f"not proof that the {cls} resists infrared control (aim, distance or an unlisted code "
                           "set may differ).")
        attack_path = ("Attacker with a universal remote operates the appliance from outside, through a window."
                       if verdict == "IR-CONTROLLABLE" else "")
    elif typ == "home_range":
        # v2.9.7 A2 (design C8): IR range from the LEFT-side LED, 10 sends per distance, each a physical
        # press answered YES / NO on the device. Instrument evidence (it gates the A3 heat-pump claims),
        # never a weakness of the home; the appliance name is not recorded.
        cls = clean_text(analysis.get("class"), 16).lower() or "appliance"
        dist = clean_text(analysis.get("distance_m"), 4) or "?"
        sends = clean_text(analysis.get("sends"), 4) or "?"
        reacted = clean_text(analysis.get("reacted"), 4) or "?"
        rate = clean_text(analysis.get("rate_pct"), 4) or "?"
        key = clean_text(analysis.get("key"), 24) or "a harmless key"
        title = f"Infrared range at {dist} m to the {cls}: {reacted}/{sends} sends reacted ({verdict.replace('-', ' ').lower()})"
        asset = f"Axoltek infrared transmitter (left-side LED) to {cls} at {dist} m"
        description = (f"The Axoltek handheld sent the {cls}'s '{key}' button {sends} time(s) from {dist} m, aimed with the "
                       f"left side of the case (where the IR LED is), one wheel press per send; the operator answered "
                       f"on the device that it reacted {reacted} time(s) ({rate} %). RELIABLE means at least 9 of 10.")
        attack_path = ""
        severity = "Info"
        remediation = ("No action needed." if verdict == "RELIABLE" else
                       "Use the device closer to the appliance, or run the aim helper, before relying on it at this distance.")
        verify = ("Repeat Infrared > Home Remotes > Range test at 1, 3 and 5 m on the device (10 sends each) and "
                  "compare the success rate.")
    elif typ == "selftest":
        # v2.9.3 (timing audit P2-9): the self-test is instrument health, not a site finding. It is
        # committed so that every NOT EVALUATED check in the report has a hardware reason next to it.
        label, verify = _RUN_TYPES[typ]
        failed = clean_text(analysis.get("failed_parts"), 160)
        passed, total = clean_text(analysis.get("passed"), 4), clean_text(analysis.get("total"), 4)
        title = (f"Instrument health: {passed or '?'}/{total or '?'} device parts passed"
                 + (f" (failed: {failed})" if failed else ""))
        asset = "Axoltek handheld (instrument)"
        loop = clean_text(analysis.get("speaker_loopback"), 16) or "not_tested"
        description = (f"The Axoltek hardware self-test ran for {_duration_text(analysis)}. "
                       + (f"Failed parts: {failed}. Checks that need these parts are NOT EVALUATED, not passed. "
                          if failed else "Every probed part answered. ")
                       + f"Speaker-to-microphone loopback: {loop}.")
        attack_path = ""
        severity = "Info"
        remediation = ("Fix or reseat the failed parts, run the self-test again, then repeat the affected checks."
                       if failed else "No action: the instrument was healthy for this assessment.")
    elif typ in _RUN_TYPES:
        label, verify = _RUN_TYPES[typ]
        band = clean_text(analysis.get("channel_or_band"), 40)
        facts = _run_facts(typ, analysis)
        title = f"{label}: {verdict.replace('-', ' ').lower()}" + (f" ({band})" if band else "")
        asset = label + (f" at {band}" if band else "")
        description = (f"The Axoltek handheld ran '{label}' for {_duration_text(analysis)} "
                       f"(outcome {outcome or 'n/a'}) and returned verdict {verdict}." + (f" {facts}" if facts else ""))
        attack_path = ""
    else:
        title = f"Device capture analysis: {typ or 'unknown'} verdict {verdict}"
        asset = f"{typ or 'unknown'} capture"
        description = f"The Axoltek handheld analysed a {typ or 'unknown'} capture and returned verdict {verdict}."
        attack_path = ""
        verify = "Repeat the capture with the Axoltek device and compare the verdict."

    # v2.9.3 (timing audit 1c/1d): a run that ended ERROR / STOPPED is reported as NOT EVALUATED
    # (never as a pass or as a clean result), with the device's reason.
    if outcome == "STOPPED" or (outcome == "ERROR" and typ != "selftest"):
        why_txt = "radio fault" if outcome == "ERROR" else "stopped early"
        reason = clean_text(analysis.get("reason"), 120) or why_txt
        label = ("Find my code (infrared)" if typ == "home_find"
                 else "Universal-remote power sweep" if typ == "home_sweep"
                 else "Infrared range test" if typ == "home_range"
                 else _RUN_TYPES.get(typ, (typ or "capture", ""))[0])
        title = f"{label} not evaluated ({why_txt})"
        severity = "Info"
        description = (f"The Axoltek '{label}' run ended {outcome} after {_duration_text(analysis)}: {reason}. "
                       "No verdict was produced, so this is NOT a pass.")
        attack_path = ""
        remediation = ("Run Settings > Hardware Self-Test, fix the reported part, then repeat the check."
                       if outcome == "ERROR" else "Repeat the check for its full duration to get a verdict.")

    # v2.9.3 review: the fault mark is in the id AND in an explicit front-matter key, so the report
    # never counts an ERROR / STOPPED run as assessed (the id used to carry no mark at all).
    not_evaluated = outcome == "STOPPED" or (outcome == "ERROR" and typ != "selftest")
    fid = finding_id(analysis)
    if not_evaluated:
        fid = fid.replace("F-RF-", "F-RF-NOT-EVALUATED-", 1)
    # v2.9.3 review: a clean result (nothing found, healthy instrument, an Info observation) is
    # evidence that the check ran, not a weakness: it must not lower the maturity score.
    evidence_only = (not not_evaluated) and severity == "Info"

    evidence = f"Axoltek capture analysis {rec_id} ({typ or 'unknown'}, verdict {verdict})"
    if evidence_hash:
        evidence += f"; pulse-timings hash {evidence_hash} (the raw signal is not stored)"
    return {
        "id": fid,
        "evaluated": "false" if not_evaluated else "",
        "evidence_only": "true" if evidence_only else "",
        "title": clean_text(title, 200),
        "severity": severity,
        "severity_rationale": clean_text(f"Set by the Axoltek on-device capture analysis (verdict {verdict}).", 200),
        "cvss": "n/a (device capture verdict; severity from the analysis)",
        "workstream": "wireless",
        "domain": DOMAIN,
        "assets": clean_text(asset, 160),
        "status": "Open",
        "source": SOURCE,
        "check_id": f"axoltek.capture.{_safe_token(typ, 12).lower() or 'unknown'}",
        "asset_key": (f"nfc:{mask_uid(analysis.get('uid_hex'))}" if typ == "nfc"
                      else f"{_safe_token(typ, 12).lower() or 'cap'}:{evidence_hash or _safe_token(rec_id)}"),
        "description": clean_text(description, 900),
        "evidence": clean_text(evidence, 300),
        "attack_path": clean_text(attack_path, 300),
        "remediation": remediation,
        "verification_steps": clean_text(verify, 300),
        "owner": "Facilities / Physical Security",
        "effort": "Medium" if severity in ("Critical", "High") else "Low",
    }


_FIELD_ORDER = ("id", "title", "severity", "severity_rationale", "cvss", "workstream", "domain", "assets", "status",
                "source", "check_id", "asset_key", "evaluated", "evidence_only", "description", "evidence",
                "attack_path", "remediation", "verification_steps", "owner", "effort")

_SEV_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _existing_severity(path: str) -> Optional[str]:
    """Severity line of an already committed finding file (None when absent / unreadable)."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            for line in fh:
                if line.startswith("severity:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        return None
    return None


def render_finding(fields: Dict[str, str], timestamp: str) -> str:
    lines = ["---"]
    for k in _FIELD_ORDER:
        v = fields.get(k, "")
        if v:
            lines.append(f"{k}: {v}")
    lines.append(f"timestamp: {timestamp}")
    lines.append("---")
    lines.append("")
    lines.append(f"# {fields['title']}")
    lines.append("")
    lines.append(f"- **Severity:** {fields['severity']} ({fields['severity_rationale']})")
    lines.append(f"- **Asset:** {fields['assets']}")
    lines.append(f"- **Evidence:** {fields['evidence']}")
    lines.append("")
    # Body text is always a "- " bullet, so a device value can never form a "key: value" line that a
    # finding reader would pick up (last occurrence wins there).
    lines.append("## What was observed")
    lines.append("- " + fields["description"])
    lines.append("")
    lines.append("## What to do")
    lines.append("- " + fields["remediation"])
    lines.append("")
    lines.append("## How to check the fix")
    lines.append("- " + fields["verification_steps"])
    lines.append("")
    return "\n".join(lines)


def commit_analyses(eng_dir: str, analyses: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Write one finding per analysis into ``<eng_dir>/findings``. Returns the written file names."""
    findings_dir = os.path.join(eng_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    written: List[str] = []
    kept: List[str] = []
    rows: List[Dict[str, str]] = []
    home_records: List[Dict[str, Any]] = []
    for a in analyses:
        # v2.9.5 review: tx_region / homefs records go to the home-assist log (the report's
        # "home_assist" section builds their finding); they are not capture findings.
        if isinstance(a, dict) and clean_text(a.get("type"), 16).lower() in HOME_RECORD_TYPES:
            home_records.append(a)
            continue
        fields = analysis_to_finding(a)
        name = fields["id"] + ".md"
        path = os.path.join(findings_dir, name)
        # v2.9.3 review: NFC findings are keyed by the card, so a later plain read of a card that was
        # already key-audited must never downgrade the stronger finding (e.g. DEFAULT-KEYS / High ->
        # CLONEABLE / Medium): the higher-severity finding for the same card is kept.
        if os.path.isfile(path):
            old = _existing_severity(path)
            if old in _SEV_RANK and _SEV_RANK[old] > _SEV_RANK.get(fields["severity"], 0):
                kept.append(name)
                continue
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_finding(fields, now))
        written.append(name)
        rows.append({"id": fields["id"], "title": fields["title"], "severity": fields["severity"]})
    home_logged = log_home_records(eng_dir, home_records) if home_records else []
    return {"ok": True, "written_count": len(written) + len(home_logged), "files": written, "findings": rows,
            "kept_stronger": kept, "home_log_rows": home_logged}


def log_home_records(eng_dir: str, records: Iterable[Dict[str, Any]]) -> List[str]:
    """Append tx_region / homefs device records to <eng>/assets/home-assist-log.jsonl (once per record id).
    Returns the record ids that were newly logged."""
    from axoltek.home import report_log
    rows = report_log.rows_from_device_records([r for r in records if isinstance(r, dict)])
    seen = {str(r.get("record_id")) for r in report_log.load_rows(eng_dir) if r.get("record_id")}
    logged: List[str] = []
    for row in rows:
        rid = str(row.get("record_id") or "")
        if rid and rid in seen:
            continue
        kind = row.pop("kind")
        report_log.append_row(eng_dir, kind, row)
        if rid:
            seen.add(rid)
            logged.append(rid)
    return logged

---
name: wifi-assessment
description: >-
  Use to assess the security and coverage of an owned wireless estate — site
  survey for signal and RF gaps, encryption and authentication review, rogue AP
  and evil-twin exposure, and segregation of guest, corporate, OT, and IoT SSIDs.
  Frames active attacks as approval-gated and disruptive. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# WiFi Assessment

Wireless extends the network past the walls of the building, and it is often the
least-governed part of the estate. A weak SSID, a flat guest network, or a rogue
access point can hand an attacker in the car park the same reach as someone at a
desk. This skill checks both the security posture and whether coverage is actually
adequate.

**Preconditions:** scope passed, in-scope SSIDs, sites, and frequency bands are
listed in `engagement/scope.md`, and you are operating under `safety-ruleset`
(passive survey and configuration review are Tier 1; any active RF attack is Tier 2).

## Site survey — coverage and RF

- **Map signal and coverage.** Walk the sites and record signal strength, dead
  zones, and over-propagation beyond the building footprint. Gaps are an
  availability and safety issue; leakage is an exposure issue.
- **Note RF health.** Channel overlap, interference, and co-channel contention
  affect both reliability and the feasibility of attacks.

## Encryption and authentication review

- **Encryption standard.** WPA3 preferred; WPA2 acceptable with caveats; WEP/WPA
  or open corporate SSIDs are findings in themselves. Flag transition modes that
  silently downgrade to the weaker option.
- **Authentication model.** 802.1X/EAP with per-user identity beats a shared PSK;
  a shared PSK that never rotates and is known estate-wide is a systemic weakness.
  Check the EAP method and certificate validation where 802.1X is used.
- **Management-frame protection (802.11w).** Verify it is enabled — its absence
  makes deauthentication and evil-twin exposure far easier.

## Rogue AP, evil twin, and segregation

- **Rogue and evil-twin exposure.** Detect unauthorized APs on the corporate
  wire and SSIDs impersonating the corporate network. Assess whether the WIDS/WIPS
  would actually detect and alert on these.
- **SSID segregation.** Guest, corporate, OT, and IoT must be isolated networks,
  not just different SSIDs sharing a VLAN. Verify guest isolation (client-to-client
  blocking, no route to internal) and that OT/IoT cannot reach corporate.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(site/SSID, masked as scope requires), evidence (survey readings, config export,
detection results), business impact, remediation (upgrade to WPA3/802.1X, enable
802.11w, isolate SSIDs, tune WIPS), and framework refs (maps to NZISM wireless,
CIS Control 12 "Network Infrastructure Management", Essential Eight adjacent
controls). Feed segregation failures to `internal-network-pentest`; score via
`risk-scoring`; sequence via `engagement-orchestrator`.

## Guardrails

- Deauthentication, handshake capture, and evil-twin/rogue-AP simulation are Tier 2
  — they are disruptive to real users and need explicit approval, a time box, and
  care to avoid affecting neighbours or out-of-scope SSIDs.
- Radio law: run deauthentication or evil-twin tests only in a shielded or isolated
  environment, or where no third-party stations can be affected, and confirm local
  radio rules first (NZ: Radiocommunications Act 1989 and the General User Radio
  Licences; see `docs/LEGAL.md`). Prefer passive checks (for example verifying that
  Protected Management Frames are required) over sending deauthentication frames.
- Any captured material (e.g. a PSK handshake) is handled only under authorized,
  offline, scoped conditions; cracking is done on approved isolated systems and the
  material is destroyed after the engagement. Never target out-of-scope networks.
- No jamming or denial-of-service under any tier. Log every active RF action in
  `activity-log.md` with time, location, and SSID.

## Run it with Axoltek

Without an Axoltek device this skill is **methodology only, no built-in automation**:
run the survey and configuration review by hand and write findings in the
`risk-scoring` schema.

With an Axoltek device paired to this computer, the GUI tab **02 · Wireless & physical
security (Axoltek device, domain 13)** (label key `gui.tab_wireless`) helps with the
passive parts:

1. **Axoltek device · pairing & standalone mode** (`gui.rf_card_device`, help id
   `rf.device`): pair the device and check it is connected.
2. **What kind of place are you checking?** (`gui.facility_q`, help id `rf.guided`) and
   the **On-device field walk checklist** (`gui.rf_fieldwalk_hdr`, help id `rf.fieldwalk`)
   guide the site walk.
3. **Capture analysis and findings** (`dev29.an_title`, help id `rf.analyses`) is receive
   only. It turns what the device heard into findings you review before they are saved.

Device set-up, radio rules and everything that transmits are covered by the
`axoltek-device-and-rf-assessment` skill; read it before any active RF step.

**CLI.** No command-line wireless collector. Use the GUI.

**Where outputs land (engagement folder).** Wireless findings are written as
`findings/DOM13-*.md` and appear in the report's wireless and physical section. The
wireless score reads "Not evaluated" until a real check has run: never present that as a
pass.

**Tier.** Passive survey, listening and configuration review are Tier 1.
Deauthentication, handshake capture and evil-twin tests are Tier 2, need a shielded or
isolated setting and must follow the radio-law note above and `docs/LEGAL.md`. Never ask
the user to type a Wi-Fi passphrase or any other password into the chat.

**How to verify.** Open the `DOM13-*` findings and check each names the site or SSID
(masked as the scope requires) and the evidence. Confirm `activity-log.md` lists every
active RF action with time, location and SSID.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.

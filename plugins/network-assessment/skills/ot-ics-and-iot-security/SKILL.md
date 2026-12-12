---
name: ot-ics-and-iot-security
description: >-
  Use to safely assess Operational Technology (OT), Industrial Control Systems (ICS),
  SCADA, Building Management Systems (BMS / HVAC / BACnet), medical IoT (IoMT), and
  smart enterprise appliances against IEC 62443, NIST SP 800-82r3, and the Purdue Model.
  Enforces strict passive/read-only safety rules so fragile PLCs and embedded controllers
  are never disrupted.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# OT / ICS, Smart Building & IoT Security Posture

Operational Technology (OT), Building Management Systems (HVAC, badge access, CCTV, UPS, elevators), and Industrial Control Systems (PLCs, RTUs, HMIs) increasingly converge with corporate IT networks. However, legacy OT protocols (Modbus, BACnet, DNP3, S7comm, EtherNet/IP) lack native authentication, and fragile embedded TCP/IP stacks can crash or fault physical machinery if subjected to aggressive port or vulnerability scans.

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`. **CRITICAL SAFETY RULE:** Active version scanning (`nmap -sV`, `-O`, `--script vuln`) is **strictly prohibited** against OT/ICS/SCADA subnets unless explicitly scoped and approved under Tier-3 change-control during a scheduled plant outage.

## Tier 1 — Passive & Non-Intrusive Architecture / Segmentation Review
1. **IT / OT Boundary & Purdue Model Segmentation Audit:**
   - Review firewall rules, router ACLs, and VLAN tables between Corporate IT (Purdue Levels 4/5), the Industrial DMZ (Level 3.5), Supervisory Control (Level 3), and Control/Field devices (Levels 0–2).
   - Verify that **no direct inbound or outbound internet connectivity** exists from OT/BMS subnets, and that all IT-to-OT telemetry flows traverse a hardened Industrial DMZ data diode, jump host, or broker.
2. **Passive Discovery & Corporate LAN Bleed-Over Detection:**
   - From the corporate IT network (without probing OT subnets directly), check ARP caches, DHCP leases, mDNS/SSDP broadcasts, and switch MAC tables (OUI vendor lookup) to detect OT/IoT devices erroneously plugged into standard corporate/user VLANs.
   - Identify exposed industrial/building management ports reachable from corporate IT workstations: Modbus TCP (`:502`), Siemens S7comm (`:102`), BACnet/IP (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`), MQTT (`:1883/:8883`), RTSP cameras (`:554`), and SNMPv1/v2c (`:161`).
3. **Remote Vendor Access & Engineering Workstations:**
   - Audit how third-party HVAC, elevator, or manufacturing vendors connect (flag shared TeamViewer/AnyDesk/unmonitored VPN accounts; require Phishing-Resistant MFA + Just-In-Time session recording via PAM bastion).

## Tier 2 — Operator-Approved Boundary Verification
Requires explicit operator approval in `approvals.json`:
1. **Cross-Zone Firewall ACL Verification (From IT toward OT Boundary Firewall):**
   - Verify from a standard corporate workstation that the OT boundary firewall drops unauthorized TCP connection attempts to industrial control ports (`:102`, `:502`, `:44818`, `:47808`).

## Tier 3 — Heavily Restricted Outage-Window OT Telemetry Verification
Requires dual Admin + CISO + Plant/Facilities Manager sign-off, SOC notification, and scheduled maintenance window:
1. **OT NDR & Protocol Anomaly Detection Verification:**
   - Replay a safepcap or execute a vendor-approved read-only HMI status query to confirm OT Network Detection & Response (Nozomi, Claroty, Dragos, Defender for IoT) alerts the SOC.

## Framework References
- **ISA/IEC 62443:** Zones and Conduits, Foundational Requirements (FR 1–7), Security Levels (SL 1–4)
- **NIST SP 800-82 Rev. 3:** Guide to Operational Technology (OT) Security & Purdue Reference Architecture
- **MITRE ATT&CK for ICS:** `T0886` (Remote Services), `T0855` (Unauthorized Command Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 & NZISM:** Control 1 (Enterprise Asset Inventory), Control 12 (Network Infrastructure Management), Control 13 (Network Monitoring)


## Run it with Axoltek

**Methodology only, no built-in automation** for OT protocol checks. Axoltek has no
Modbus, BACnet, S7comm, DNP3 or EtherNet/IP probes, and it must not be pointed at OT
subnets with active version scanning (see the safety rule above).

What Axoltek does help with:

- **Keep OT out of the scan.** Put OT/ICS/BMS subnets under `outOfScope` in
  `engagement/scope.json` via **01 · Scope & Engagement** (label key `gui.card_scope`,
  help id `scope`). Out-of-scope always wins, so the guard refuses any command that would
  touch them.
- **Bleed-over detection from the IT side.** A normal Tier 1 run (**Run Security
  Assessment**, `gui.btn_run`, help id `run.controls`) on corporate ranges records any
  exposed industrial or building-management ports in `assets/inventory.json`. Review that
  file for `502`, `102`, `47808`, `44818`, `20000`, `4840`, `1883`/`8883`, `554` and
  `161`. Axoltek does not raise a dedicated OT finding for them: write the finding by hand.
- **Never auto-touch.** The remediation and patch-ring planners classify OT assets as
  never-auto-touch: any change to them needs a Tier 3 approval.

**CLI.** `./tools/easy-run.ps1 -Tier 1` on the IT ranges only. Do not use
`Invoke-SafeScan.ps1` against OT addresses.

**Where outputs land.** `assets/inventory.json`, `evidence/`, `activity-log.md`; your
hand-written findings go in `findings/`.

**Tier.** Passive review is Tier 1, boundary verification is Tier 2, and any OT telemetry
verification is Tier 3 with the sign-offs listed above.

**How to verify.** Confirm the OT ranges appear under `outOfScope` in `scope.json` and
that `activity-log.md` shows no command against them.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi and network tools

[Back to the guide contents](index.md)

Languages: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

Menu 1 checks the Wi-Fi around you and, once the device has joined your own network, watches that network for intruders.

In Bluetooth mode, choosing any Wi-Fi item first restarts the device into normal mode (about 10 s). LAN tools, Net diagnostics and WireGuard then wait up to 20 s for the saved Wi-Fi to join.

<!-- feature: wifi-scan -->
## Scan and inspect access points

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### What it does

Lists the Wi-Fi networks around you (three passes, active and passive, up to about 12 s) and grades each one: open, old WEP/WPA, WPA2-only, hidden or strong signal leaking outside.

<!-- section: when -->
### When to use it

To check your own Wi-Fi security or see what an outsider can see from the street.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only listens to network announcements; it never connects. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 1. Wi-Fi, highlight 1. Scan & Inspect APs and press the wheel.
2. Wait for the scan to finish (up to about 12 s; it ends as soon as the passes are done).
3. Turn the wheel to step through the networks, most at-risk first.
4. Press the wheel or OK to leave.

![Scan and inspect access points: the menu item, highlighted](../images/wifi-scan-menu.png)

![Scan and inspect access points: the list of networks (names masked)](../images/wifi-scan-run.png)

<!-- section: result -->
### What the result means

Each card shows the severity (CRIT, HIGH, MED, LOW or PASS), the channel and signal, the weakness (WEAK) and the fix (FIX), for example "Enable WPA3-SAE/PMF". In the screenshots, network names are masked as WiFi-01.

<!-- section: next -->
### What to do next

Fix the weakest network first on your router. The voice command "scan network" starts this same scan.

<!-- feature: wifi-sniff -->
## Probe and EAPOL sniff

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### What it does

Listens to Wi-Fi traffic for 120 seconds and counts probe requests (phones asking for known networks), EAPOL handshakes (devices joining) and deauthentication frames.

<!-- section: when -->
### When to use it

To see how chatty the devices around you are, or whether someone is kicking devices off Wi-Fi.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only receives, but it counts frames from bystanders' phones too. Collect only what the test needs. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 1. Wi-Fi, highlight 2. Probe/EAPOL Sniff and press the wheel.
2. Watch the countdown (120 s). Turn the wheel for +60 s, or press BACK to stop early.
3. Line 2 says whether it hops channels 1-13 or is locked to one channel (for example while the device is joined to Wi-Fi).
4. Read the end card and press the wheel or OK.

![Probe and EAPOL sniff: the menu item, highlighted](../images/wifi-sniff-menu.png)

![Probe and EAPOL sniff: the run screen while it works](../images/wifi-sniff-run.png)

<!-- section: result -->
### What the result means

Probes, EAPOL, deauth and beacon counts. Zero frames, not even beacons, means a very quiet place or a Wi-Fi receive fault. Deauth frames shown in red mean someone may be attacking a network.

<!-- section: next -->
### What to do next

If you see deauth frames on your own network, enable Protected Management Frames (802.11w) on the router.

<!-- feature: wifi-portal -->
## Captive portal awareness test

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### What it does

Starts a fake guest Wi-Fi hotspot with a login page, to test whether people join unknown networks. It counts page views and acknowledgements; it never asks for or keeps passwords.

<!-- section: when -->
### When to use it

Only in a planned staff-awareness exercise on your own premises, with permission.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits a Wi-Fi network that real people may join. Use it only with consent and switch it off straight after. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 1. Wi-Fi, highlight 3. Captive Portal AP and press the wheel. A settings list opens; nothing is sent yet.
2. Optional: turn to 2. Tpl and press to change the page design.
3. Turn to 1. [START Captive Portal] and press the wheel to start it. Note: choosing 3. Preset, 4. CloneAP or 5. Custom SSID also starts the hotspot with that name.
4. Press 1. [STOP Portal AP] when done, then 6. [Back to Menu].

![Captive portal awareness test: the menu item, highlighted](../images/wifi-portal-menu.png)

<!-- section: result -->
### What the result means

The header shows PORTAL ON with V (views) and C (people who pressed accept). High numbers mean staff need awareness training.

<!-- section: next -->
### What to do next

Stop the portal, delete the counts you do not need, and brief staff on joining unknown Wi-Fi.

<!-- feature: wifi-wids -->
## Deauth WIDS check

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### What it does

A 60-second listener like the sniff, focused on deauthentication attacks (a simple wireless intrusion detector).

<!-- section: when -->
### When to use it

When Wi-Fi keeps dropping for no clear reason.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only receives; the device never sends deauthentication frames. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 1. Wi-Fi, highlight 4. Deauth WIDS Check and press the wheel.
2. Let it run 60 s (turn for +30 s, BACK to stop).
3. Read the end card.

![Deauth WIDS check: the menu item, highlighted](../images/wifi-wids-menu.png)

![Deauth WIDS check: the run screen while it works](../images/wifi-wids-run.png)

<!-- section: result -->
### What the result means

"Deauth/WIDS Alerts" above zero (shown in red) means deauthentication frames were seen nearby.

<!-- section: next -->
### What to do next

Repeat near the access point; if alerts continue, enable 802.11w on the router and tell whoever runs the network.

<!-- feature: wifi-tripwire -->
## LAN tripwire

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### What it does

Opens decoy service ports (such as SSH, SMB, RDP) on the device's own address on your network. Nobody should ever connect to them, so any connection is an alarm.

<!-- section: when -->
### When to use it

As a cheap early-warning sensor on your home or office network.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only listens on the device itself and never connects out. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. First join your Wi-Fi: 9. Settings > 1. Connect Local WiFi.
2. Open 1. Wi-Fi, highlight 5. LAN Tripwire and press the wheel.
3. Press the wheel to arm or disarm it. Turn the wheel to scroll through hits.
4. Press OK/BACK (or hold the wheel) to leave; the tripwire keeps running in the background. In Bluetooth mode the device first restarts into normal mode and waits for the saved Wi-Fi.

![LAN tripwire: the menu item, highlighted](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### What the result means

Each hit shows the time, the visitor's address and the port, plus the first bytes it sent ("peek"). Any hit means something is scanning your network.

<!-- section: next -->
### What to do next

Find the device at that address. The GUI's alert service can send these alerts to your phone.

<!-- feature: wifi-baseline -->
## Set the LAN baseline

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### What it does

Sweeps your network gently (about 17 requests a second, for up to 45 s) and saves the list of devices that are there now. The sweep can finish early; that counts as completed. New-Device Watch compares against it.

<!-- section: when -->
### When to use it

Once, when you know every device on the network is yours.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only asks "who is there"; it never logs in to or scans the devices. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Join your Wi-Fi first (9. Settings > 1).
2. Open 1. Wi-Fi, highlight 6. Set LAN Baseline and press the wheel.
3. Press the wheel to sweep and save. This replaces any old baseline.
4. Wait for the progress bar, then press OK/BACK to leave (OK during the sweep cancels it).

![Set the LAN baseline: the menu item, highlighted](../images/wifi-baseline-menu.png)

<!-- section: result -->
### What the result means

"Saved baseline: N devs" is the number of devices recorded.

<!-- section: next -->
### What to do next

Turn on 7. New-Device Watch.

<!-- feature: wifi-watch -->
## New-device watch

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### What it does

Every few minutes (10 by default) it sweeps the network and alerts you about new devices, a changed router address (a sign of ARP spoofing), DNS answers that look hijacked and captive-portal changes.

<!-- section: when -->
### When to use it

At home or in a small office where you know which devices belong.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Same gentle sweep as the baseline; it never port-scans anything. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Set a baseline first (6. Set LAN Baseline).
2. Open 1. Wi-Fi, highlight 7. New-Device Watch and press the wheel.
3. Press the wheel to switch the watch on or off. Turn to scroll through the alerts.
4. Press OK/BACK to leave; the watch keeps running.

![New-device watch: the menu item, highlighted](../images/wifi-watch-menu.png)

<!-- section: result -->
### What the result means

"Base" vs "Now" shows how many devices were expected and seen. DNS:HIJACK? or Net:PORTAL in red need attention. Phones with random addresses can look new every day.

<!-- section: next -->
### What to do next

Check unknown devices in 8. Show LAN Devices and on your router.

<!-- feature: wifi-devices -->
## Show LAN devices

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### What it does

Lists the devices found on your network with their address and hardware ID. Its sweep takes up to 45 s and can finish early (completed). In the screenshots, addresses and hardware IDs are masked.

<!-- section: when -->
### When to use it

To see what is on your network right now.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read-only list; pressing the wheel runs the same gentle sweep as the baseline. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 1. Wi-Fi, highlight 8. Show LAN Devices and press the wheel.
2. Turn to scroll. Press the wheel to sweep again.
3. Press OK/BACK to leave.

![Show LAN devices: the menu item, highlighted](../images/wifi-devices-menu.png)

<!-- section: result -->
### What the result means

A * in red marks a device that is not in the baseline. An r marks a randomised (private) address, common on phones. The router is shown in green.

<!-- section: next -->
### What to do next

Identify every * device. If one is unknown, change your Wi-Fi password.

<!-- feature: wifi-diag -->
## Network diagnostics

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### What it does

A pocket network tester: Wi-Fi link details, IP/gateway/DNS, ping, DNS lookup, a check of one TCP port, and latency plus speed. A run takes at most 50 s; the GUI stays responsive and can stop it.

<!-- section: when -->
### When to use it

When "the internet is slow" or one device cannot reach a server.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Each test touches one target only, when you ask. It is not a port scanner. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Join Wi-Fi first (9. Settings > 1).
2. Open 1. Wi-Fi, highlight 9. Net Diagnostics and press the wheel.
3. Turn to a test and press the wheel to run it. Use Target> and Port> to change what is tested.
4. Press OK/BACK (or choose [Back]) to leave.

![Network diagnostics: the menu item, highlighted](../images/wifi-diag-menu.png)

![Network diagnostics: the run screen while it works](../images/wifi-diag-run.png)

<!-- section: result -->
### What the result means

PING OK or PING FAILED, DNS OK or DNS FAILED, and timings. A failed gateway ping points at Wi-Fi; a working ping with failed DNS points at DNS.

<!-- section: next -->
### What to do next

Fix the first layer that fails (Wi-Fi, then router, then DNS, then the server).

<!-- feature: wifi-wireguard -->
## WireGuard VPN

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### What it does

Connects the device to your own WireGuard VPN server, so its traffic goes through your VPN on untrusted networks.

<!-- section: when -->
### When to use it

On public Wi-Fi, or to reach your home network from outside.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. The keys can only be loaded over the USB cable from the GUI and are never shown or sent back. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Load the VPN settings from the GUI over USB (Wireless tab > WireGuard VPN).
2. On the device open 1. Wi-Fi > 10. WireGuard VPN.
3. Choose Connect VPN and press the wheel. Status / Details shows the state.
4. Choose Disconnect VPN when done; OK/BACK leaves.

![WireGuard VPN: the menu item, highlighted](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### What the result means

The title shows UP when connected, READY when configured but off, and NO CFG when no settings are loaded.

<!-- section: next -->
### What to do next

Turn Auto-connect on only if you want the VPN every time the device joins Wi-Fi.

<!-- feature: wifi-travel -->
## Travel router

**Where to find it:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### What it does

Shares the Wi-Fi the device has joined (for example a hotel) as its own protected hotspot, so your laptop and phone only see the device. It switches off after a timer (60 minutes by default).

<!-- section: when -->
### When to use it

When travelling, to keep your own devices off a shared network.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits a Wi-Fi hotspot. Use it for your own devices only. The password is shown only on the device screen. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Join the upstream Wi-Fi first (9. Settings > 1).
2. Open 1. Wi-Fi, highlight 11. Travel Router and press the wheel.
3. Choose Start Hotspot. Choose Show SSID + Password to read the details on the device.
4. Choose Stop Hotspot when done. [Back] leaves it running in the background.

![Travel router: the menu item, highlighted](../images/wifi-travel-menu.png)

<!-- section: result -->
### What the result means

The status line shows how many clients are connected and when it switches off. While it runs, the device's pairing hotspot is off: use the USB cable for the GUI.

<!-- section: next -->
### What to do next

Stop the hotspot when you leave. Use New Password before sharing it with a new group.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek device guide

Languages: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

This guide explains, in plain language, every function of the Axoltek handheld (a LilyGO T-Embed CC1101 Plus running Axoltek OS). Each function has the same six parts: what it does, when to use it, whether it is safe and legal, the exact button presses, what the result means and what to do next.

## Before you start

- Only test equipment, networks and cards that you own or have written permission to test.
- Functions marked TRANSMITS send radio, infrared or Wi-Fi signals. They are regulated. The transmit region is locked to New Zealand by default: 315 and 868 MHz are refused there. Changing the region needs the USB cable, the region name typed in the GUI and a press of the wheel on the device.
- Every transmit is checked by appliance type: heaters are only ever switched OFF outside their own remote page; gates, garage doors, alarms, locks and vehicles are refused. Sending without you at the device (unattended or scheduled sending) is not built in.
- Saved remotes, NFC tags and home remotes are kept in the device's home storage. If the device has no network time, set its clock from the GUI (it uses your PC's clock).
- Start with [Getting started](getting-started.md): it explains the wheel, the BACK button and the run screen that every scan uses.
- Bluetooth items restart the device into Bluetooth mode (about 10 s; the header shows BT MODE and the wake word is off). You leave it with BACK on the BLE menu, after 5 minutes idle, or by choosing a Wi-Fi or voice item. See [Bluetooth mode](getting-started.md).
- If a scan finds nothing or says "radio fault", run Settings > 16. Hardware Self-Test.

## Pages

1. [Getting started](getting-started.md): Buttons, wheel, BACK, the run screen, Bluetooth mode and pairing with the GUI.
2. [Wi-Fi and network tools](wifi-network.md): Wi-Fi scans, sniffing, the captive-portal test and the network tools.
3. [Sub-GHz radio (remote controls)](sub-ghz.md): Remote controls: capture, analyse fixed vs rolling codes, replay, spectrum.
4. [NFC cards and tags (13.56 MHz)](nfc.md): Access cards and tags: read, check the keys, emulate.
5. [Bluetooth (BLE) and 2.4 GHz](ble-24ghz.md): Bluetooth devices, trackers and 2.4 GHz keyboard dongles.
6. [Infrared](infrared.md): TV, projector and home remotes: capture, replay, Find my code, learn your own remotes, import files, universal power-off.
7. [BadUSB and USB tools](badusb-usb.md): USB checklist cards, the USB test session and the USB build info.
8. [Voice and audio](voice-audio.md): Voice commands, wake word, sound meter and AI tips.
9. [Guided field walk](field-walk.md): A five-checkpoint walk around a site.
10. [Settings and hardware self-test](settings-selftest.md): Wi-Fi, AI, pairing, clock, sound, display, reset and the hardware self-test.
11. [The war room (for the people who decide)](war-room.md): For the two approvers, no computer knowledge needed: phone notices, reading a card, Go, No-Go or wait, and undo.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

The Axoltek handheld device and its firmware are proprietary and are not part of this repository. The firmware is unpublished and is not covered by the Apache License 2.0.

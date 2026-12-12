<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) and 2.4 GHz

[Back to the guide contents](index.md)

Languages: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

Menu 4 lists nearby Bluetooth Low Energy devices, looks for trackers and checks for wireless keyboard dongles. The Bluetooth items restart the device into Bluetooth mode first (see [Bluetooth mode](getting-started.md)).

<!-- feature: ble-scan -->
## BLE device scan

**Where to find it:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### What it does

Scans for Bluetooth Low Energy devices for 15 seconds and reports how many there are, trackers, possible card skimmers and the strongest device.

<!-- section: when -->
### When to use it

To see what Bluetooth devices are around, for example in a meeting room.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only listens, but device names and addresses can be personal information. Keep only what you need. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 4. BLE & 2.4G, highlight 1. BLE Device Scan and press the wheel.
2. The screen shows "Restarting into Bluetooth mode (~10 s)" and the device restarts. The header then shows BT MODE and the scan runs by itself for 15 s (turn for +15 s, BACK to stop). Results survive the restart and reach the GUI.
3. Read the card.

![BLE device scan: the menu item, highlighted](../images/ble-scan-menu.png)

![BLE device scan: the run screen while it works](../images/ble-scan-run.png)

<!-- section: result -->
### What the result means

"BLE devices: N". Trackers listed in amber need a look. In the screenshots, Bluetooth device names are masked. "No BLE advertisers" means the radio worked and nothing was nearby. "The BLE radio did not start" is a fault.

<!-- section: next -->
### What to do next

Use 2. Tracker/Skimmer to focus on trackers. To leave Bluetooth mode: press BACK on this menu, leave the device idle for 5 minutes, or choose any Wi-Fi or voice item; the device restarts into normal mode.

<!-- feature: ble-tracker -->
## Tracker and skimmer scan

**Where to find it:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### What it does

A 30-second Bluetooth scan (in Bluetooth mode), focused on known tracker types (such as AirTag-style tags) and skimmer-like devices.

<!-- section: when -->
### When to use it

If you suspect someone is tracking you or a card terminal has been tampered with.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only listens. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 4. BLE & 2.4G, highlight 2. Tracker/Skimmer and press the wheel.
2. After the restart into Bluetooth mode, move around slowly during the 30 s; turn for +30 s.
3. Read the card.

![Tracker and skimmer scan: the menu item, highlighted](../images/ble-tracker-menu.png)

<!-- section: result -->
### What the result means

"Trackers:" names the tracker type found. A strong signal that follows you around is the warning sign.

<!-- section: next -->
### What to do next

Search your bag and car; for skimmers, tell the terminal's owner. To leave Bluetooth mode: press BACK on this menu, leave the device idle for 5 minutes, or choose any Wi-Fi or voice item; the device restarts into normal mode.

<!-- feature: ble-mousejack -->
## nRF24 MouseJack check

**Where to find it:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### What it does

Sweeps the 2.4 GHz channels used by many wireless keyboards and mice to find dongles that may accept injected keystrokes.

<!-- section: when -->
### When to use it

To check your own wireless keyboards and mice.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only receives. Test only your own keyboards and mice. This part needs the optional nRF24 module. It does not need Bluetooth mode. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 4. BLE & 2.4G, highlight 3. nRF24 MouseJack and press the wheel.
2. Use the keyboard or mouse nearby during the sweep.
3. Read the card.

![nRF24 MouseJack check: the menu item, highlighted](../images/ble-mousejack-menu.png)

<!-- section: result -->
### What the result means

"RISK: HID Dongle Candidate!" means a possibly vulnerable dongle was seen. ERROR with "may not be fitted" means this board has no nRF24 module, so there is no verdict.

<!-- section: next -->
### What to do next

Update the dongle firmware (for example Logitech Unifying) or replace it with a Bluetooth model.

<!-- feature: ble-badble -->
## BadBLE HID check

**Where to find it:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### What it does

Scans for Bluetooth keyboards and other input devices nearby that a computer could pair with, for 20 s (turn for +10 s).

<!-- section: when -->
### When to use it

To check that your computers do not pair with unknown Bluetooth keyboards.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** On this firmware it only scans. The GUI still asks for a typed confirmation because it belongs to the keystroke-test family. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 4. BLE & 2.4G, highlight 4. BadBLE HID Test and press the wheel. The device restarts into Bluetooth mode and lands on this row with "BT MODE READY / Not started automatically. / Press the wheel on it": it never starts by itself, so press the wheel again to run it.
2. Read the card.

![BadBLE HID check: the menu item, highlighted](../images/ble-badble-menu.png)

<!-- section: result -->
### What the result means

"WARN: Open BLE HID in range" means a Bluetooth input device is advertising nearby. "PASS: No Rogue BLE HID Found" is good.

<!-- section: next -->
### What to do next

Make sure your computers only pair Bluetooth devices after a user approves them. To leave Bluetooth mode: press BACK on this menu, leave the device idle for 5 minutes, or choose any Wi-Fi or voice item; the device restarts into normal mode.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

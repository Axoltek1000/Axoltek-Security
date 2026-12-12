<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB and USB tools

[Back to the guide contents](index.md)

Languages: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

Menu 6 holds USB security checklists and the tools for sharing the SD card with a computer.

<!-- feature: usb-hidcards -->
## USB security checklist cards

**Where to find it:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### What it does

Items 1 to 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) show a checklist card about USB keyboard attacks: check that your computers block unknown USB keyboards when locked. On this firmware they do not type anything.

<!-- section: when -->
### When to use it

When reviewing USB device policies.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** They only show a card. The GUI asks for a typed confirmation because they belong to the keystroke-test family. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 6. BadUSB HID, highlight one of items 1-4 and press the wheel.
2. Read the card and press the wheel.

![USB security checklist cards: the menu item, highlighted](../images/usb-hidcards-menu.png)

<!-- section: result -->
### What the result means

The card names the check (for example "Win+R Lock-Screen Check") and the policy to verify.

The card title reads "GUIDANCE ONLY - not tested": nothing was sent to a computer, so it is a checklist, never a pass.

<!-- section: next -->
### What to do next

Check the USB device-control policy on your computers.

<!-- feature: usb-sddrive -->
## USB SD drive (USB test session)

**Where to find it:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### What it does

Starts one USB test session: the computer sees the device's SD card as a USB drive (read-only or read-write). It needs a MicroSD card; without one the session cannot start (check the MicroSD line of Settings > 16. Hardware Self-Test). The GUI's USB link disconnects during the session and the device restarts afterwards.

<!-- section: when -->
### When to use it

To copy captures or logs off the SD card without the GUI.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It changes the USB connection, so it needs a physical 2-second hold on the wheel and is never started from the PC. Read-write lets the computer change or delete files. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 6. BadUSB HID, highlight 5. USB SD Drive and press the wheel.
2. Turn to SD drive read-only (recommended) and press the wheel.
3. Hold the wheel down for 2 seconds to confirm (OK cancels).
4. Copy the files, then end the session on the device. It ends by itself after 15 minutes and the device restarts.

![USB SD drive (USB test session): the menu item, highlighted](../images/usb-sddrive-menu.png)

<!-- section: result -->
### What the result means

The computer shows a new drive. After the restart the device is back on its normal USB port.

<!-- section: next -->
### What to do next

Reconnect the GUI after the restart.

<!-- feature: usb-info -->
## USB mode and build

**Where to find it:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### What it does

Explains which firmware build is running (default or USB tools) and how to switch.

<!-- section: when -->
### When to use it

When the device does not appear on the PC as expected.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Information only. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 6. BadUSB HID, highlight 6. USB Mode / Build and press the wheel.
2. Turn the wheel to scroll; press OK to leave.

![USB mode and build: the menu item, highlighted](../images/usb-info-menu.png)

![USB mode and build: the run screen while it works](../images/usb-info-run.png)

<!-- section: result -->
### What the result means

"USB MODE: DEFAULT BUILD" or "TOOLS BUILD", with recovery steps.

<!-- section: next -->
### What to do next

Since v2.9.5, if the PC does not see the device after you unplug and replug the cable while it runs on battery, the default build may re-attach to the PC by itself within a few seconds (this has not yet been confirmed on hardware). If the PC still cannot see the device, unplug and plug in again, or hold the wheel while plugging in the cable to reach recovery mode.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Getting started

[Back to the guide contents](index.md)

Languages: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Learn the controls once; every function on the device uses them the same way.

<!-- feature: start-controls -->
## Buttons, wheel and BACK

<!-- section: what -->
### What it does

The device has a wheel you can turn and press, and a separate side button that the screens call OK or BACK. Turning moves the highlight, pressing the wheel opens or starts the highlighted item, and BACK goes back or stops.

Since firmware v2.9.9 the side button is Back on every screen. Back always takes you one step back and never sends, saves, deletes or answers YES; a delete question always starts on NO. Where this guide says "press OK to go back" or "OK stops", it means this side button.

<!-- section: when -->
### When to use it

Every time you use the device without the PC.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Moving around the menus never starts anything by itself. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. On the main menu, turn the wheel to highlight one of the nine modules (1. Wi-Fi to 9. Settings).
2. Press the wheel to open the module's list. The first item is highlighted.
3. Turn the wheel to the item you want and press the wheel to start it.
4. Press BACK to close the list, or choose the last item, [Back to Main].
5. Shortcut: pressing OK on the main menu starts the module's main item (Sub-GHz: 3. Capture Remote; Settings: opens the list).
6. On any feature screen, hold the wheel down for about a second to leave it.

![Buttons, wheel and BACK: the main menu](../images/start-controls-home.png)

<!-- section: result -->
### What the result means

The highlighted line shows where you are. After a function ends you land back on the list you started it from.

<!-- section: next -->
### What to do next

Read the next section about the run screen, then try Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## The run screen (countdown, Stop, more time)

<!-- section: what -->
### What it does

Every scan, capture or listen opens the same run screen: the function name, a countdown such as "Listening 00:12/00:30", a progress bar, live lines and a footer. The footer reads "BACK/Click=Stop Turn=+15s" (the time you can add, which depends on the item) or, when the time cannot be extended, "BACK or Click = Stop".

Every timed item shows its expected time. Sweeps (Wi-Fi scan, LAN baseline, Show LAN Devices, Net diagnostics, the self-test) can finish before the time is up; that counts as completed, not stopped. Capture items (IR capture, Sub-GHz capture, NFC read) stop as soon as they capture something. The GUI stays connected during a run, and its Stop button works.

<!-- section: when -->
### When to use it

Whenever a function takes longer than a moment.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. The run screen itself never transmits or confirms anything. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Start any scan, for example Sub-GHz > 3. Capture Remote.
2. Watch the countdown. Turn the wheel one step to add the time shown in the footer (for example "Turn=+15s"). If the footer has no "Turn=", the time cannot be extended.
3. Press BACK or the wheel at any time to stop. The device stops within a fraction of a second.
4. Read the end card and press the wheel or OK to continue.

![The run screen (countdown, Stop, more time): the run screen while it works](../images/start-runscreen-run.png)

<!-- section: result -->
### What the result means

The end card always says one of four things. DONE: something was found, or a sweep finished early and completed. NOTHING FOUND: the radio listened for (almost) the whole time but nothing was there. ERROR: a part is missing or not working, with the reason. STOPPED: you stopped it early, so the result is partial.

<!-- section: next -->
### What to do next

If you get ERROR, run Settings > 16. Hardware Self-Test. If you get NOTHING FOUND, move closer and try again, or listen longer.

<!-- feature: start-btmode -->
## Bluetooth mode

<!-- section: what -->
### What it does

Bluetooth needs the device to restart, because voice and Wi-Fi do not fit in memory beside Bluetooth. The device restarts into Bluetooth mode (about 10 s), runs the Bluetooth item, and stays in that mode until you leave it.

<!-- section: when -->
### When to use it

It happens by itself when you choose 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer or 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset, or 9. Settings > 5. Pair BT Audio/Mic, or when the GUI runs the BLE part of the self-test.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Switching mode is only a restart; nothing is sent and nothing is started that you did not choose. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Choose the Bluetooth item, for example 4. BLE & 2.4G > 1. BLE Device Scan.
2. The screen shows "Restarting into Bluetooth mode (~10 s)" and the device restarts.
3. The header now shows BT MODE and the scan starts by itself. BadBLE is the exception: it waits on its row with "BT MODE READY / Not started automatically. / Press the wheel on it", and you press the wheel yourself.
4. To leave, press BACK on the BLE menu (or choose [Back to Main] there), leave the device idle for 5 minutes, or choose a Wi-Fi or voice item. The device restarts into normal mode (about 10 s).

![Bluetooth mode: the restart card](../images/start-btmode-restart.png)

![Bluetooth mode: the BLE menu with the BT MODE header](../images/start-btmode-header.png)

<!-- section: result -->
### What the result means

Results survive the restart and reach the GUI and the report. While in Bluetooth mode the wake word and voice commands are off, and Wi-Fi may be off, so use the USB cable for the GUI. "BT MODE FAILED" means Bluetooth did not start twice in a row and the device went back to normal mode.

<!-- section: next -->
### What to do next

To check the Bluetooth radio itself, run Settings > 16. Hardware Self-Test while the device is in Bluetooth mode.

<!-- feature: start-pairing -->
## Pairing with the GUI

**Where to find it:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### What it does

Links the Axoltek platform GUI on your PC to the device, so the Wireless tab can show live runs, start scans and read results.

<!-- section: when -->
### When to use it

The first time you use the device with a PC, or after a factory reset.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Over the USB cable the GUI pairs without a code. Over Wi-Fi it needs the 6-digit code shown on the device, and wrong codes are locked out. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Plug the device into the PC with a USB cable.
2. In the GUI open the Wireless tab, choose pairing mode Auto (or USB Serial) and press Verify & Pair.
3. Without a cable: connect the PC to the device's Wi-Fi hotspot Axoltek-Field-Pair, choose the hotspot mode in the GUI, then on the device open 9. Settings > 4. GUI Pairing Code and type the 6-digit code into the GUI.
4. Press BACK on the device to close the code screen.

![Pairing with the GUI: the menu item, highlighted](../images/start-pairing-menu.png)

<!-- section: result -->
### What the result means

The GUI shows the device as paired and starts showing its screen and status. Changes such as arming the tripwire or starting runs from the GUI need the USB cable.

After a restart into or out of Bluetooth mode, the GUI pairs again by itself over USB; over Wi-Fi it asks for the code again.

Privacy mode, switched on from the GUI or over the USB cable for screenshots, masks the pairing code, addresses (192.168.x.x), network names (WiFi-01), hardware addresses, NFC card IDs, Bluetooth names and the clock. It stays on through a Bluetooth-mode restart but not after the device is switched off.

<!-- section: next -->
### What to do next

Open the GUI card "Live runs, self-test & capture analysis" to follow runs and press its Device guide button to open this guide.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Settings and hardware self-test

[Back to the guide contents](index.md)

Languages: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

Menu 9 holds the device settings. Press OK on the main menu while Settings is highlighted to open this list directly.

<!-- feature: settings-wifi -->
## Connect to Wi-Fi

**Where to find it:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### What it does

Scans for networks, lets you pick one and type its password with the wheel, and saves it.

<!-- section: when -->
### When to use it

Before using the network tools, NTP time, internet radio or Ollama.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. The password is stored on the device and is never shown in screenshots. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 1. Connect Local WiFi and press the wheel.
2. Turn to your network and press the wheel.
3. Type the password: turn to each character and press the wheel. Press OK (or choose [SAVE]) to save.

![Connect to Wi-Fi: the menu item, highlighted](../images/settings-wifi-menu.png)

<!-- section: result -->
### What the result means

The device joins the network; the status bar shows it is connected. You can also send the Wi-Fi details from the GUI.

<!-- section: next -->
### What to do next

Set the time zone (7. Time Zone) so the clock syncs.

<!-- feature: settings-ai -->
## AI connection (Ollama host, API key, providers)

**Where to find it:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### What it does

2. Set Ollama IP/Host and 3. Set LLM API Key are typed with the wheel. 10. Add LLM / Voice explains that cloud providers are added from the GUI.

<!-- section: when -->
### When to use it

To use the AI tip or voice providers.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Keys stay on the device and are not shown in screenshots. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 2. Set Ollama IP/Host and press the wheel.
2. Type the address and port (for example 192.168.x.x:11434, with your server's address) and press OK to save.
3. For a key, use 3. Set LLM API Key the same way, or paste it in the GUI instead.

![AI connection (Ollama host, API key, providers): the menu item, highlighted](../images/settings-ai-menu.png)

<!-- section: result -->
### What the result means

The saved value is used by 7. Voice & Mic > 1. Ask Ollama Voice.

<!-- section: next -->
### What to do next

Test it with 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## GUI pairing code

**Where to find it:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### What it does

Shows the 6-digit code the GUI needs to pair over Wi-Fi, and can make a new one.

<!-- section: when -->
### When to use it

When pairing over the Wi-Fi hotspot, or to cut off a PC that knew the old code.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. A new code also ends every existing Wi-Fi session. The screen is never captured for screenshots. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 4. GUI Pairing Code and press the wheel.
2. Type the code into the GUI.
3. To make a new code, turn to New PIN and press the wheel. Press BACK to leave.

![GUI pairing code: the menu item, highlighted](../images/settings-pairing-menu.png)

<!-- section: result -->
### What the result means

The GUI shows the device as paired.

<!-- section: next -->
### What to do next

See Getting started > Pairing with the GUI.

<!-- feature: settings-bt -->
## Pair Bluetooth audio or microphone

**Where to find it:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### What it does

The same Bluetooth audio screen as Voice & Mic > 4: classic Bluetooth audio is not supported by this chip. Its scan restarts the device into Bluetooth mode (about 10 s).

<!-- section: when -->
### When to use it

Only to confirm the limitation.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 5. Pair BT Audio/Mic and press the wheel.
2. Read the message and choose the last row to leave.

![Pair Bluetooth audio or microphone: the menu item, highlighted](../images/settings-bt-menu.png)

<!-- section: result -->
### What the result means

"BT AUDIO UNAVAILABLE".

<!-- section: next -->
### What to do next

Use the built-in speaker and microphone. Leave Bluetooth mode with BACK on the BLE menu, 5 minutes idle, or any Wi-Fi or voice item.

<!-- feature: settings-clock -->
## Clock, timer and time zone

**Where to find it:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### What it does

6. Set Clock & Timer sets the day and time and a countdown timer (off, 5, 15, 30 or 60 minutes). 7. Time Zone picks your zone and syncs the time over Wi-Fi.

<!-- section: when -->
### When to use it

After first use, or when the clock is wrong.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 7. Time Zone and press the wheel; turn to your zone and press the wheel.
2. For manual time, open 6. Set Clock & Timer: turn to a field, press to edit, turn to change, press again.
3. Choose Save & Exit (or press OK) to save.

![Clock, timer and time zone: the menu item, highlighted](../images/settings-clock-menu.png)

<!-- section: result -->
### What the result means

"TIME ZONE SET" with "Synced" if Wi-Fi was available; otherwise the zone is saved and syncs later.

No network time? With the device on the USB cable, open the GUI panel "Home Assist foundations (storage, clock, transmit region)" and press "Sync device clock from this PC": the device takes the PC's clock ("Device clock set from this PC.").

<!-- section: next -->
### What to do next

Nothing else; logs and checkpoints now carry the right time.

<!-- feature: settings-radio -->
## Internet radio and device volume

**Where to find it:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### What it does

8. Internet Radio plays a stream through the built-in speaker (needs Wi-Fi). 9. Device Volume sets the volume for beeps, voice and radio.

<!-- section: when -->
### When to use it

For background audio, or to make beeps louder or quieter.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 9. Device Volume, press the wheel, turn to set the level and press the wheel to save.
2. For radio, open 8. Internet Radio, turn to a station and press the wheel; choose Stop to stop. OK raises the volume.

![Internet radio and device volume: the menu item, highlighted](../images/settings-radio-menu.png)

<!-- section: result -->
### What the result means

"VOLUME SAVED" with the level (0-21). "RADIO START FAILED" means no Wi-Fi or the stream is unreachable.

<!-- section: next -->
### What to do next

Nothing else.

<!-- feature: settings-display -->
## Screen rotation and brightness

**Where to find it:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### What it does

11. Rotate Screen 180 turns the display upside down. 12. Brightness/Stealth cycles 100%, 65%, 35% and Stealth (LED ring off).

<!-- section: when -->
### When to use it

For left-handed use, or to be discreet.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 11. Rotate Screen 180 or 12. Brightness/Stealth and press the wheel.
2. Press again to keep cycling.

![Screen rotation and brightness: the menu item, highlighted](../images/settings-display-menu.png)

<!-- section: result -->
### What the result means

The card confirms the new mode; it is saved and kept after a restart.

<!-- section: next -->
### What to do next

Nothing else.

<!-- feature: settings-clear -->
## Clear captures

**Where to find it:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### What it does

Erases all saved remotes, NFC tags and the field-walk log, including the copies kept in the device's home storage. Wi-Fi and AI settings are kept.

<!-- section: when -->
### When to use it

After a test, so no captured signals stay on the device.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It asks first, with NO selected. (In the saved lists, [Clear All Remotes] also asks first, "Delete all N remotes?"; the [Clear Saved NFC Tags] row does not ask: it erases straight away.) Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 13. Clear Captures and press the wheel.
2. Turn to YES and press the wheel to erase, or press the wheel on NO to cancel.

![Clear captures: the menu item, highlighted](../images/settings-clear-menu.png)

<!-- section: result -->
### What the result means

"CAPTURE VAULT CLEARED!": the saved lists are empty. "VAULT NOT FULLY CLEARED" means the copies in home storage could not be removed; a Factory Reset erases them.

<!-- section: next -->
### What to do next

Commit any findings you need to the report before clearing.

<!-- feature: settings-protected -->
## Factory reset and power off

**Where to find it:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### What it does

14. Factory Reset erases all settings, keys, the pairing code and captures and restarts the device. 15. Power Off Device switches it off.

<!-- section: when -->
### When to use it

Before giving the device to someone else (reset), or to save battery (power off).

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Both are protected: they can only be chosen on the device itself, never from the PC or by voice. The reset asks first, with NO selected. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings and highlight 14. Factory Reset or 15. Power Off Device.
2. Press the wheel. For the reset, turn to YES and press the wheel to confirm.

![Factory reset and power off: the menu item, highlighted](../images/settings-protected-menu.png)

<!-- section: result -->
### What the result means

After a reset the device restarts with default settings and a new pairing code.

<!-- section: next -->
### What to do next

Pair the GUI again and set Wi-Fi and the time zone.

<!-- feature: settings-selftest -->
## Hardware self-test

**Where to find it:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### What it does

Checks 9 parts: Sub-GHz radio CC1101 (chip ID and a live noise test), PN532 NFC reader, infrared receiver, 2.4 GHz nRF24 module, MicroSD card, microphone, speaker loopback, internal RAM and the BLE radio. Each gets PASS or FAIL with a fix. The infrared line also checks that the timing hardware used for IR capture and replay can start.

<!-- section: when -->
### When to use it

Before a site visit, after a drop, or whenever a scan reports a fault or always finds nothing.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only reads the hardware and never transmits. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 9. Settings, highlight 16. Hardware Self-Test and press the wheel.
2. Wait up to about 20 s while each part is checked; it can finish early. The GUI stays responsive and can run the self-test in Bluetooth mode too.
3. Read the summary card. In the GUI, the Hardware self-test panel shows every line.

![Hardware self-test: the menu item, highlighted](../images/settings-selftest-menu.png)

![Hardware self-test: the run screen while it works](../images/settings-selftest-run.png)

![Hardware self-test: the summary card](../images/settings-selftest-done.png)

<!-- section: result -->
### What the result means

"SELF-TEST: N/M OK", where M is the number of parts actually checked (a skipped BLE line is not counted). A failed part is listed with its fix, for example "Reseat the CC1101 module" or "Module not fitted on this board revision" for nRF24.

The test now plays a short 1 kHz beep and listens for it with the microphone, and asks the NFC reader for its firmware version. A speaker that is muted is reported as "not tested", not as a pass.

BLE line: in normal mode the BLE radio is not probed. The line reports the last Bluetooth-mode start since power-on, or "Not checked: BLE runs in BT mode only" (skipped, not a failure). Its fix: run a BLE scan (the device restarts into Bluetooth mode), then run the self-test there.

MicroSD line: with no card fitted it shows FAIL with a fix. That is expected if you have no card; it only affects the USB SD drive and logging.

<!-- section: next -->
### What to do next

Fix failed parts before trusting scans that depend on them. A missing nRF24 only affects the MouseJack check.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

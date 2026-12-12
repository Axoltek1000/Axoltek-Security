<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Voice and audio

[Back to the guide contents](index.md)

Languages: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

Menu 7 covers the microphone, the speaker, offline voice commands and the AI helper.

<!-- feature: voice-ollama -->
## Ask Ollama (AI tip)

**Where to find it:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### What it does

Sends a short summary of the latest scans to your local Ollama AI server and shows a one-line security tip. Without Wi-Fi or Ollama it shows a built-in tip instead.

<!-- section: when -->
### When to use it

For a quick plain-language hint after a scan.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Only counts and frequencies are sent, and only to the Ollama address you set. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Set the server first: 9. Settings > 2. Set Ollama IP/Host, and join Wi-Fi.
2. Open 7. Voice & Mic, highlight 1. Ask Ollama Voice and press the wheel.
3. Wait up to 60 s (this time cannot be extended) and read the card. The GUI stays responsive meanwhile.

![Ask Ollama (AI tip): the menu item, highlighted](../images/voice-ollama-menu.png)

<!-- section: result -->
### What the result means

"OLLAMA AI RESPONSE" shows the AI's tip. "ON-DEVICE AI ADVISOR" means the server was not reached and a built-in tip is shown.

<!-- section: next -->
### What to do next

Treat the tip as a hint; check it against the full report.

<!-- feature: voice-dbmeter -->
## Acoustic dB meter

**Where to find it:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### What it does

Measures the sound level for 30 seconds (turn the wheel for +30 s) and shows average, minimum and maximum, and whether speech was heard.

<!-- section: when -->
### When to use it

To check whether a room is quiet enough for confidential conversations, or to test the microphone.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Nothing is recorded or sent; only levels are measured. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 7. Voice & Mic, highlight 2. Acoustic dB Meter and press the wheel.
2. Watch the live level. Turn for +30 s; BACK stops.
3. Read the card.

![Acoustic dB meter: the menu item, highlighted](../images/voice-dbmeter-menu.png)

![Acoustic dB meter: the run screen while it works](../images/voice-dbmeter-run.png)

<!-- section: result -->
### What the result means

"Average: N dB SPL" and "Voice / Conversation: ACTIVE" or "Quiet Room". "Mic returns silence" is a microphone fault.

The meter now shows "Leq N dB(A) uncal." with Lmin and Lmax: an A-weighted average of the sound energy over the whole run. The microphone is not calibrated, so compare readings with each other, not with a sound-level meter.

<!-- section: next -->
### What to do next

If conversations carry into public areas, add sound masking or move meetings.

<!-- feature: voice-fox -->
## RF fox-hunt tone

**Where to find it:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### What it does

Switches on a tone whose pitch rises as the Sub-GHz signal gets stronger, so you can walk towards a hidden transmitter.

<!-- section: when -->
### When to use it

To find a transmitter you heard in the spectrum view.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only receives on the current band. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Tune the band first (2. Sub-GHz > 1. Cycle Band).
2. Open 7. Voice & Mic, highlight 3. RF Fox-Hunt Tone and press the wheel to switch it on.
3. Walk around; the higher the pitch, the closer you are.
4. Choose the item again to switch it off.

![RF fox-hunt tone: the menu item, highlighted](../images/voice-fox-menu.png)

<!-- section: result -->
### What the result means

"RF FOX-HUNT TONE: ON" with the band and current signal level.

<!-- section: next -->
### What to do next

Once found, capture the signal with 2. Sub-GHz > 3. Capture Remote.

<!-- feature: voice-bt -->
## Pair a Bluetooth headset

**Where to find it:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### What it does

Scans for Bluetooth audio devices. The device's chip supports only Bluetooth Low Energy, so classic headsets cannot connect; the screen says so.

<!-- section: when -->
### When to use it

Only to confirm this limitation.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 7. Voice & Mic, highlight 4. Pair BT Headset and press the wheel.
2. Choose the scan row: the device restarts into Bluetooth mode (about 10 s). Then choose any headset row and read the message.
3. Choose the last row to leave.

![Pair a Bluetooth headset: the menu item, highlighted](../images/voice-bt-menu.png)

<!-- section: result -->
### What the result means

"BT AUDIO UNAVAILABLE": use the built-in speaker instead. The message is the same in Bluetooth mode.

<!-- section: next -->
### What to do next

Leave Bluetooth mode with BACK on the BLE menu, 5 minutes idle, or any Wi-Fi or voice item (for example 5. Voice Commands); the device restarts into normal mode.

<!-- feature: voice-commands -->
## Voice commands

**Where to find it:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### What it does

Recognises short spoken English commands on the device, with no internet: say "Hi ESP", then a command such as "scan network", "battery status", "start canary" or "volume up". A command opens the same screen as the menu.

<!-- section: when -->
### When to use it

Hands-free use in the field.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Speech is processed on the device. Commands that change something (canary on/off, volume) wait for you to turn to YES and press the wheel; voice never transmits. In Bluetooth mode voice commands are off; choosing 5. Voice Commands restarts the device into normal mode first. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 7. Voice & Mic, highlight 5. Voice Commands and press the wheel.
2. Say "Hi ESP", wait for the beep, then say the command. Or press the wheel to talk without the wake word.
3. For a command that changes a setting, turn to YES and press the wheel within 15 seconds.
4. Press OK (or hold the wheel) to leave.

![Voice commands: the menu item, highlighted](../images/voice-commands-menu.png)

![Voice commands: the run screen while it works](../images/voice-commands-run.png)

<!-- section: result -->
### What the result means

"Heard:" shows the command and "Result:" what happened. "scan network" opens the Wi-Fi scan run screen. "Unavailable" means the speech models are not installed.

<!-- section: next -->
### What to do next

Turn on 6. Wake Word On/Off to use voice without opening this screen.

<!-- feature: voice-wake -->
## Wake word on/off

**Where to find it:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### What it does

Switches background listening for "Hi ESP" on or off. When on, voice commands work from the main menu too, and the setting survives a restart.

<!-- section: when -->
### When to use it

If you want voice control all the time.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It uses extra battery. Other microphone features pause it while they run. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 7. Voice & Mic, highlight 6. Wake Word On/Off and press the wheel.
2. Read the card (WAKE WORD: ON or OFF).

![Wake word on/off: the menu item, highlighted](../images/voice-wake-menu.png)

<!-- section: result -->
### What the result means

ON: say "Hi ESP" then a command at any time. OFF: the microphone is released. In Bluetooth mode the wake word is always off; it comes back when the device restarts into normal mode.

<!-- section: next -->
### What to do next

Switch it off when you do not need it, to save battery.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

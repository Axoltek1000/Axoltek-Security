<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sub-GHz radio (remote controls)

[Back to the guide contents](index.md)

Languages: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

Menu 2 works with the radio remotes used by gates, garage doors, alarms and sockets (315, 433.92, 868 and 915 MHz). It can tell you whether a remote is easy to copy.

<!-- feature: subghz-band -->
## Cycle band

**Where to find it:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### What it does

Moves the Sub-GHz radio to the next band: 433.92, 315, 868.35 and 915 MHz, and shows the noise level there.

<!-- section: when -->
### When to use it

Before capturing a remote that uses another band. In New Zealand and Australia most remotes use 433.92 MHz.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only tunes the receiver. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 2. Sub-GHz, highlight 1. Cycle Band (NZ/AU) and press the wheel.
2. Repeat until the card shows the band you want.
3. Press the wheel or OK to close the card.

![Cycle band: the menu item, highlighted](../images/subghz-band-menu.png)

<!-- section: result -->
### What the result means

"Live Noise Floor" around -100 dBm is a quiet band. "RADIO FAULT: CC1101 missing" in red means the radio module is not working.

The noise floor is shown as a range ("Noise floor A..B dBm (4x)") from four settled readings. "RSSI floor stuck" means the radio is not really receiving: run the Self-Test.

<!-- section: next -->
### What to do next

Not sure of the band? Use 2. Freq Hopper Sweep while pressing the remote.

<!-- feature: subghz-hopper -->
## Frequency hopper sweep

**Where to find it:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### What it does

Listens on 315, 433.92, 868 and 915 MHz in turn (1 second on each band, 2 passes: 8 seconds in all) and reports the strongest signal.

<!-- section: when -->
### When to use it

To find which band a remote uses: keep pressing the remote while it sweeps.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only receives. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 2. Sub-GHz, highlight 2. Freq Hopper Sweep and press the wheel.
2. Keep pressing the remote button close to the device during the sweep.
3. Read the end card.

![Frequency hopper sweep: the menu item, highlighted](../images/subghz-hopper-menu.png)

![Frequency hopper sweep: the run screen while it works](../images/subghz-hopper-run.png)

<!-- section: result -->
### What the result means

"Strongest: X MHz" with a peak above -82 dBm means a signal was found there. "No carrier" means nothing strong was heard. "CC1101 RSSI floor stuck" is a radio fault, not a quiet band.

The sweep listens 1 second on each of the 4 bands, twice. Hold the remote button down for the whole sweep: a single short press is easily missed.

<!-- section: next -->
### What to do next

Cycle the band to the strongest frequency, then capture.

<!-- feature: subghz-capture -->
## Capture a remote and check if it can be copied

**Where to find it:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### What it does

Listens for up to 30 seconds for up to 3 presses of the same button on a radio remote (waiting for you to let go between presses, so one long press never counts twice), compares them and tells you whether the remote uses a fixed code (easy to copy) or a rolling code (changes every press). Only a FIXED code (identical presses) is saved as playable in the 8-slot list. A ROLLING or UNKNOWN code is kept as evidence only and is never replayed. A single press is never saved as playable. An infrared remote is captured from its first press.

<!-- section: when -->
### When to use it

To check how secure your own gate, garage, alarm or socket remote is.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only receives. Capture only remotes you own. Never capture or replay a car key. Rolling-code remotes are captured and classified only, never replayed. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Set the right band first (1. Cycle Band).
2. Open 2. Sub-GHz, highlight 3. Capture Remote and press the wheel (or press OK on the main menu while Sub-GHz is highlighted).
3. Hold the remote close to the device and press the SAME button up to 3 times, about 1 second apart, letting go in between (the screen shows "Press 1/3" and "Release the button"). Turn the wheel for +30 s if you need more time.
4. Read the card: "FIXED CODE SAVED!" means it was saved as playable; "EVIDENCE ONLY: ..." ("Kept as evidence only - rolling/unknown: no replay") means it was recorded but will never be replayed. Press the wheel to close it.
5. In the GUI, press Load analyses in "Capture analysis and findings" to see the verdict. The GUI button "Classify a remote (3 presses)" does all three presses in one run.

![Capture a remote and check if it can be copied: the menu item, highlighted](../images/subghz-capture-menu.png)

![Capture a remote and check if it can be copied: the run screen while it works](../images/subghz-capture-run.png)

<!-- section: result -->
### What the result means

FIXED (High): the same code every press, so anyone who records it once can replay it. ROLLING (Low): the code changes every press, which resists simple replay. UNKNOWN (Info): the presses did not match cleanly; capture again closer to the antenna. "1 press: press 2-3 times" means only one press was heard: run it again and press more times. "Nothing in 30 s" means the radio worked but heard nothing. ROLLING and UNKNOWN codes are kept as evidence only (their raw timings are not stored) and the device never replays them.

The code label tells you what was decoded: "OOK PT2262/EV1527" is used only for a complete 24- or 25-bit frame; other complete frames are "OOK fixed-length (N-bit frame)"; a short or broken frame is "Unknown OOK (partial N bits)" and counts as UNKNOWN.

<!-- section: next -->
### What to do next

For a FIXED remote, replace the receiver with a rolling-code one or update its firmware. Use Commit findings in the GUI to put the verdict in the report.

<!-- feature: subghz-saved -->
## Saved remotes (play)

**Where to find it:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### What it does

Lists the remotes you captured (radio and infrared share one 8-slot list). Pick one to play it (one clean copy) or delete it. Only FIXED codes and complete infrared codes can be played. Radio entries marked [?] cannot be played: a rolling code shows "ROLLING: never replayed", and an unverified one (for example saved by older firmware) shows "UNKNOWN: re-capture to verify".

<!-- section: when -->
### When to use it

To prove, on your own equipment, that a fixed-code remote can be copied.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits. Only replay to equipment you own. Rolling-code and unverified remotes are never replayed. The transmit region is locked to New Zealand by default, and the device refuses bands not allowed in that region (315 and 868 MHz in New Zealand). Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 2. Sub-GHz, highlight 4. Saved Remotes (Play) and press the wheel.
2. Turn to a saved remote (RF or IR with its code) and press the wheel: a card opens with Play, Delete and Back ("Play (locked)" for an entry that cannot be played).
3. Choose Play: one frame is sent straight away. On the result card, press the wheel to get back to the Play / Delete / Back card, or OK to leave.
4. To remove one entry, choose Delete: "DELETE REMOTE N?" (Click = Yes, OK = No). [Clear All Remotes] removes every IR and sub-GHz entry, only after "Delete all N remotes?" (Click = Yes, OK = No). Commit your findings first.

![Saved remotes (play): the menu item, highlighted](../images/subghz-saved-menu.png)

<!-- section: result -->
### What the result means

"SINGLE-FRAME PLAY TX!" means it was sent: one clean frame and the pause the remote leaves between frames, sent 5 times like a held button, on the exact frequency of the capture. IR entries show the infrared card with the carrier retry (see Infrared). "PLAY FAILED" means nothing was sent (for example the band is blocked or the radio is missing). "NOT PLAYABLE" with "Kept as evidence only - rolling/unknown: no replay" means the entry is a rolling or unverified code: capture it again with 2-3 presses. "REMOTES CLEARED" means Clear All Remotes emptied the whole list. In the GUI, the panel "Saved remotes on the device" lists the same entries with a Delete button for each (Play only on playable entries, with the typed confirmation).

<!-- section: next -->
### What to do next

If your receiver reacted to the copy, record it as a finding and plan a rolling-code upgrade.

<!-- feature: subghz-universal -->
## Universal remote

**Where to find it:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### What it does

Sends power codes for 9 TV and projector brands by infrared (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 and RC6, TCL/Hisense Roku, Toshiba and Epson projector, each in its own protocol and carrier), then a short 433.92 MHz burst, with progress and a Stop. Air-conditioners, heat pumps, heaters, fans and other smart-home devices are not in this sweep: use 3. Capture Remote and Infrared Teach & test for those.

<!-- section: when -->
### When to use it

To check, on your own screens, whether they react to a generic remote.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits as soon as you press the wheel. It can switch off nearby screens; warn people first. The 433.92 MHz burst passes the region check first. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Aim the left side of the device (where the IR LED is) at your TV or projector, 1-2 m away.
2. Open 2. Sub-GHz, highlight 5. Universal Remote and press the wheel.
3. Watch the progress; press BACK to stop at any time.
4. Read the card and press the wheel.

![Universal remote: the menu item, highlighted](../images/subghz-universal-menu.png)

<!-- section: result -->
### What the result means

"IR codes sent: N/9 brands" and "433.92MHz burst: SENT", "blocked: <reason>" (the region rules stopped it) or "no CC1101".

After sending, the device asks "DID THE TARGET REACT?". Choose YES only if you saw the screen react; only then is the test saved as a result.

<!-- section: next -->
### What to do next

If nothing happened, check the infrared LED on the left side of the case with a phone camera (it shows a purple flash).

<!-- feature: subghz-spectrum -->
## Spectrum view

**Where to find it:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### What it does

Shows how busy a radio band is, as a live bar graph and a scrolling waterfall with a marker.

<!-- section: when -->
### When to use it

To see whether a remote, sensor or alarm is transmitting, or to find a quiet channel.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Receive only; it never transmits. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 2. Sub-GHz, highlight 6. Spectrum View and press the wheel.
2. Press the wheel to change the band preset. Turn the wheel to move the marker.
3. Press OK (or hold the wheel) to leave.

![Spectrum view: the menu item, highlighted](../images/subghz-spectrum-menu.png)

![Spectrum view: the run screen while it works](../images/subghz-spectrum-run.png)

<!-- section: result -->
### What the result means

Peaks are active transmitters. A flat line can simply mean a quiet band; press a remote nearby to check the view works. "CC1101 not detected" means the radio module is missing.

<!-- section: next -->
### What to do next

Capture the signal you saw with 3. Capture Remote.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

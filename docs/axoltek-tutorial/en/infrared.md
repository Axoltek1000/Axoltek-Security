<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infrared

[Back to the guide contents](index.md)

Languages: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

Menu 5 works with TV, projector, fan, light and heat-pump (air-conditioner) remotes. Infrared has no security at all: any copied code works. The IR LED and the IR receiver are both on the left side of the case, so always aim the left side ("LEFT side IR window") at the remote or the appliance. Since firmware v2.9.8, 2. Universal Remote opens the UNIVERSAL REMOTE category picker: power sweeps and Find my brand per category (TV, projector, soundbar, set-top box, heat pump OFF, fan, LED light, purifier), Learn or capture, and My remotes. Since v2.9.7, 5. Home Remotes is the everyday remote for your own appliances and 6. Rooms lists them by room.

<!-- feature: ir-capture -->
## Capture an IR remote

**Where to find it:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### What it does

Listens for up to 20 seconds for one infrared remote press (it stops as soon as a code is captured; turning the wheel adds +20 s) and records it with 1 µs hardware timing. It decodes NEC, Samsung, Sony (12, 15 or 20 bits), Panasonic, Philips RC5/RC6, LG, Sharp and JVC, and since v2.9.6 also RCA, Midea24, RC6-6-32 (Windows Media Center) and Symphony; anything else is kept as raw timing. Long heat-pump / air-conditioner codes that arrive in several parts are joined into one whole frame (up to 4 parts). It also notes whether the remote repeats the code while the button is held, then saves it.

<!-- section: when -->
### When to use it

To copy your own TV, projector or air-conditioner remote, or to check what equipment can be controlled by IR.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only receives. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 5. Infrared, highlight 1. Capture IR Remote and press the wheel.
2. The screen says "Aim at LEFT side IR window": aim the remote at the left side of the device, close up, and press a button once.
3. Read the card.

![Capture an IR remote: the menu item, highlighted](../images/ir-capture-menu.png)

![Capture an IR remote: the run screen while it works](../images/ir-capture-run.png)

<!-- section: result -->
### What the result means

"IR SAVED TO REMOTE LIST!" with the protocol, the address and command (or the raw edge count), how many repeats it heard and how many frames a replay sends. Every IR code can be copied (Info), which matters only for security equipment. "Frame incomplete: retry" means the device caught a long code part-way through: press the button again. "IR receiver stuck LOW" is a fault, often caused by sunlight or a lamp. "RMT ... busy" means the receiver hardware could not start; run the self-test.

The card also offers **Teach & test**: press the wheel and press the same remote button 2 more times. The device compares the captures (same decoded code, or raw timings within tolerance) and shows TEACH: CONSISTENT or TEACH: INCONSISTENT. Capturing does not transmit.

<!-- section: next -->
### What to do next

Replay it from 3. Saved Remotes (Play) to check it works. To keep a whole remote (every button, with a name), use Learn a remote in Home Remotes instead.

To find a replay that really works on your TV or device, use Teach & test (see Saved IR remotes).

<!-- feature: ir-universal -->
## Universal Remote (power sweeps by category, Find my brand, Learn, your remotes)

**Where to find it:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### What it does

Since firmware v2.9.8, 2. Universal Remote opens the UNIVERSAL REMOTE screen: a pre-programmed remote organised by category, with about 1,070 code sets from Axoltek's own table and openly licensed collections (the NOTICE and PROVENANCE files ship with the source). The categories are TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light and Air purifier, then Learn or capture and My remotes. Each category has:

- **Power sweep**: one press sends every brand's power code in New Zealand popularity order (TV: about 300 codes), with the brand on screen. For heat pumps and air conditioners it is an **OFF sweep**: only each brand's OFF code is ever sent.
- **TV power sweep (quick)** (TV only): the old 9-brand sweep, then a 433.92 MHz burst.
- **Find my brand**: choose the brand (or "I don't know the brand") and try its code sets one press at a time.
- **Brand list A-Z**: the same, with the brands in alphabetical order.

Learn or capture copies your own remote button by button; My remotes lists every remote you found, learned or installed. A heat pump / AC found by the OFF sweep holds its OFF code only; for full control (mode, temperature, fan) use Heat pump / AC > Full remote set-up (see Heat pump / AC remote below).

<!-- section: when -->
### When to use it

To switch a TV, projector, soundbar, set-top box, fan, LED light or purifier on or off when you do not know which code it uses (for example in a home you are visiting), to switch a heat pump off, or to show that infrared equipment obeys any remote in line of sight.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** Sweeps, Find my brand, test sends and your remotes send infrared (the quick TV sweep also sends a 433.92 MHz burst). A sweep starts only with a press of the wheel on the device and then sends one code per brand with a short gap; OK stops it at once. Every other send needs its own wheel press. The GUI can only open a sweep's start card (with the typed TRANSMIT confirmation); it can move through the lists but never start a sweep or a send, and the device then shows "Press the wheel on device". Every code is checked by appliance type: heat pumps and air conditioners only ever get their OFF code, heaters are never swept, and gates, garage doors, alarms, locks and vehicles are refused. The GUI's Universal Remote button (with the typed confirmation) also only opens the quick TV sweep's start card; the sweep starts with the wheel press on the device. Use it only on your own equipment or with the owner's permission. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 5. Infrared, highlight 2. Universal Remote and press the wheel. The UNIVERSAL REMOTE list opens (turn to move, press the wheel to open, OK to go back).
2. Choose the category, for example TV, then Power sweep (Heat pump / AC: OFF sweep).
3. Aim the left side of the device at the appliance, 1-3 m away, and press the wheel on the start card. Each brand's code is sent in turn with its name on screen.
4. The moment the appliance reacts, press the wheel ("it reacted"). OK stops the sweep instead.
5. If you stopped with OK or the sweep ended, answer "DID IT REACT?": turn to YES and press the wheel only if it reacted. NO is selected first.
6. On "WHICH ONE?" the device shows the code just before the stop. Press the wheel to send it again; turn to go to an earlier or later code. Each send is one press.
7. When the appliance reacts, answer YES: the brand's whole remote is saved ("REMOTE BOUND") and appears in My remotes. NO shows the code before it.
8. Find my brand or Brand list A-Z: choose the brand; each code set has its own SEND card (press the wheel), then answer DID IT REACT?.
9. Learn or capture: choose the type and capture each button of your own remote, aimed at the LEFT side IR window. My remotes: open a remote and press the wheel on a button to send it.

![Universal Remote: the menu item, highlighted](../images/ir-universal-menu.png)

<!-- section: result -->
### What the result means

"REMOTE BOUND ... Saved as <id>": that brand's code set worked and the whole remote is saved. "NO REACTION ... Nothing was saved.": no code made it react; try Find my brand, a different aim, or Learn or capture. "Not sent: <reason>" means the transmit check refused that code and nothing was sent. A found remote is saved for the report as an Info finding that names the brand: infrared has no password, so anyone in line of sight (even through a window) can control that appliance.

<!-- section: next -->
### What to do next

Use the saved remote from My remotes or Home Remotes. In the GUI's Home remotes panel, Universal sweep stages a category's sweep on the device (typed TRANSMIT, over the USB cable); you still press the wheel on the device. Keep infrared-controlled equipment out of view of windows. If nothing reacts at all, check the IR LED on the left side of the case with a phone camera.

<!-- feature: ir-home-files -->
## Import and export remote files (GUI)

**Where to find it:** the platform GUI, Home remotes panel (Find my code, import, installed remotes), with the device on the USB cable.

<!-- section: what -->
### What it does

Reads remote code files from your own computer, checks them and installs them on the device as home remotes. Formats: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV and Climate JSON. From Flipper files it reads NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer and raw codes; other protocols are skipped with a warning, never guessed. The device can also send the newer protocols NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 and LEGO Power Functions. The same panel lists the remotes on the device, exports one as a Flipper .ir file and deletes one.

Signed library packs (.axopack files) are a separate way to add remote codes: the maintainer builds and signs them with the platform's pack tool (see the developer notes in [docs/CHANGELOG.md](../../CHANGELOG.md)). Until the maintainer has created a release key, the device refuses every pack. A pack never contains heat or security appliance classes (heaters, alarms, gates, locks and similar).

<!-- section: when -->
### When to use it

To reuse a remote file you already have, to back up a remote you learned on the device, or to tidy up the remotes on the device.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Checking and installing a file only uploads codes over the USB cable; nothing is sent to any appliance. Sending stays on the device, one wheel press per send. IRDB CSV files have their own restrictive licence: import only a file you obtained yourself, for your own devices, after reading the notice. Remotes from IRDB files or from files of unknown origin stay on your computer and device and are left out of every shared bundle. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Plug the device in with the USB cable and open the Home remotes panel in the GUI.
2. Under "Import codes from a file", choose the Format, the Appliance type, where the file came from and a Name, then choose the code file (512 KB at most).
3. For an IRDB CSV file, read the licence notice and tick "I obtained this file myself and will use it on my own devices only."
4. Press Check file. For each remote that is ready, press Install on device.
5. Under "Remotes on the device", press Load list. Export .ir saves a remote as a file; Delete removes it after you confirm.

<!-- section: result -->
### What the result means

"N remote(s) ready, M code(s) skipped" after the check. "Installed on the device as <id>": the remote now appears in HOME REMOTES on the device. "The file is larger than 512 KB." means the file was not read. Heat pump / AC files (Climate JSON) are still stored for learning only in v2.9.9 and cannot be sent; for full heat-pump control use Heat pump / AC > Full remote set-up on the device.

<!-- section: next -->
### What to do next

On the device, open 5. Infrared > 5. Home Remotes and choose the remote by name to send its buttons (one wheel press per send).

<!-- feature: ir-home-remotes -->
## Home Remotes (daily-use remotes, big buttons, tester, aim and range)

**Where to find it:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### What it does

Since firmware v2.9.7, 5. Home Remotes turns the device into the everyday remote for the appliances you set up (with Find my code, Learn a remote or a GUI import). The HOME REMOTES list has:

- **Your remotes by name.** Each opens a full-screen remote page: 12 buttons per page (power, volume, mute, channels, input, arrows and OK, numbers, guide, play / pause / stop, rewind / fast forward), the last tile is Options.
- **By type**: TV, Sound / AV / players (soundbar, AV receiver, DVD / Blu-ray, consoles, media PCs), Projector / screen, Set-top box / media (Freeview box, Roku player, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: a large-font, high-contrast remote with 4 to 7 big buttons per appliance (for example Power, Vol +, Vol -, Ch +, Ch -, Mute on a TV) and MORE for every button.
- **Remote tester**: checks whether a remote works. It only receives and never saves.
- **Aim helper**: tries one harmless key (Mute, Info, ...) in up to 6 ways (as learned, sent 2x or 3x, carrier 38, 36 or 40 kHz) and keeps the one your appliance reacts to.
- **Range test (1/3/5 m)**: 10 sends of a harmless key at 1, 3 or 5 m; the success rate is kept for the report.
- **Set up remotes**: the screen of 2. Universal Remote (the UNIVERSAL REMOTE category picker: power sweeps, Find my brand, Learn or capture, My remotes).

Per type: a projector's Off is the "Off x2" button (sent twice, 1.5 s apart) and On is refused for 90 seconds after it (lamp cool-down); motorised screens have Scr down, Scr up and Scr stop; LED lights have On, Off, brightness and colours, and flashing or strobe modes are never sent. A learned heat pump / AC remote sends its OFF only; a pre-programmed one (Heat pump / AC > Full remote set-up, see below) opens its own heat pump remote screen.

<!-- section: when -->
### When to use it

Every day, as the remote for your own TV, soundbar, projector, set-top box or LED lights; Big buttons for family members who prefer large, clear buttons; the tester when a remote seems dead; the aim helper and the range test before you rely on the device from across the room.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** Every button sends infrared, and every send is one press of the wheel on the device. Holding the wheel repeats only Vol, Ch, the arrows and brightness (about 3 per second, at most 10 sends) and stops when you let go. The GUI, voice commands and remote control cannot press for you: the remote pages refuse remote select, turn and back, and starting 5. Home Remotes or 6. Rooms from the GUI opens nothing and sends nothing. Nothing is sent by a timer or a schedule. Every send passes the appliance-type check: a heater button that could switch it ON shows a red HEATER WARNING first and never repeats; gates, garage doors, alarms, locks and vehicles are refused. The remote tester only receives. Use it only on your own equipment. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 5. Infrared, highlight 5. Home Remotes and press the wheel. The HOME REMOTES list opens (turn to move, press the wheel to open, OK to go back).
2. Choose a remote by name, or By type, then the type, then the remote. Its remote page opens: turn the wheel to move between buttons, press the wheel to send the highlighted button once, press OK to go back.
3. To change volume, channel, arrows or brightness quickly, keep the wheel pressed on that button: after half a second it sends again about 3 times a second, at most 10 sends, until you let go.
4. Big buttons: choose "Big buttons: OFF" in the list to switch it ON (it is remembered). Remotes then open with 4 to 7 large buttons; MORE shows every button.
5. Options (the last tile of a full remote page): All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m), or Button list / delete for this remote.
6. Remote tester: choose it, aim your own remote at the LEFT side of the device and press any button. The card shows the code it heard and whether it belongs to one of your remotes. Press OK to stop.
7. Aim helper: choose the remote, point the LEFT side of the device at the appliance, press the wheel on each AIM card to send the test key once and answer DID IT REACT? (YES only if it reacted).
8. Range test: stand 1, 3 or 5 m from the appliance, choose the remote and the distance, then press the wheel on each of the 10 RANGE cards and answer DID IT REACT? after every send. Repeat for the other distances. For a heat pump, switch it off first: the test sends its OFF button.
9. Set up remotes opens the same screen as 2. Universal Remote (the UNIVERSAL REMOTE category picker: power sweeps, Find my brand, Learn or capture, My remotes).

![Home Remotes: the menu item, highlighted](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### What the result means

The footer shows "Sent: <button>" (with "x N" after a held button). "NOT SENT" with a reason means the transmit check refused that send. "OFF sent twice. Cooling down" follows a projector Off; "Cooling down: wait N s" means On is still refused. A heat pump / AC shows "Learned remote: OFF only".

Aim helper: "AIM SAVED" means every later send of that remote uses the variant; "NO VARIANT WORKED" means nothing was changed. Range test: "RANGE 3 m: 9/10" with RELIABLE (9 or 10 reacted), PARTIAL (5 to 8) or UNRELIABLE (fewer than 5). A test stopped before 10 sends is NOT EVALUATED. Each result is saved for the report as Info (a measurement of the device, not a weakness of your home) and is listed in the GUI Home remotes panel under "Infrared range test". Remote tester: "REMOTE WORKS: N HEARD" with the protocol and code; "Nothing heard yet" means check the remote's batteries and aim.

<!-- section: next -->
### What to do next

Put each remote in a room (Options > Room, or in the GUI) and use 6. Rooms. Run the range test at 1, 3 and 5 m to your TV and to your heat-pump indoor unit. A learned heat pump remote is range-tested with its OFF button; a pre-programmed one is checked with "Send OFF now" on its own remote screen from 1, 3 and 5 m. Keep infrared-controlled equipment out of view of windows.

<!-- feature: ir-heat-pump -->
## Heat pump / AC remote (pre-programmed, all main brands)

**Where to find it:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### What it does

Since firmware v2.9.9 the device is a full remote for heat pumps and air conditioners of all main brands, without teaching it any button. It knows the remote protocols of 22 brands in NZ order (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco and more), with several model families per brand. Set-up is one OFF test per family: the device sends that family's OFF and you answer whether the unit turned off. The saved remote then shows the full state: power, mode (auto, cool, heat, dry, fan only), set-point 16-31 C within the unit's own limits, fan speed, swing, quiet / powerful / econo where the unit has them, and the unit's own OFF timer. Inside the device, the proprietary firmware builds the frames with the IRremoteESP8266 library (v2.9.0, LGPL-2.1), uses its protocol numbering and sends them through the device's normal infrared transmitter. The heat pump catalogue that the platform's pack builder sends to the device holds only protocol facts (protocol and model numbers, temperature limits) and no library code.

<!-- section: when -->
### When to use it

When you want to set the heat pump from across the room, or the original remote is lost or broken. Infrared is one-way: the unit never reports back, so the screen shows the state the device last sent (marked "~" for units whose remote sends toggle codes).

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** Every send is one press of the wheel on the device, on an OFF TEST card or on the SEND row. Changing a setting never sends anything. The GUI can only stage a state or open the set-up; it cannot press for you, and a remote select on SEND is refused. There is no ON timer and no schedule: only the unit's own OFF timer. Sweeps and scenes stay OFF-only, and heaters stay OFF-only (a heat pump is not a heater). Use it only on your own equipment. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 5. Infrared, highlight 2. Universal Remote and press the wheel. Choose Heat pump / AC, then Full remote set-up.
2. Choose the brand (NZ order). A brand marked "(learn only)" has no built-in codes: use Learn a remote or the OFF sweep instead.
3. Choose "Try each in order" (recommended) or the remote model printed on your own remote. Switch the heat pump ON with its own remote and aim the LEFT side of the device at the indoor unit.
4. On each OFF TEST card press the wheel once: the device sends that family's OFF. Answer DID IT TURN OFF? on the device (NO is the default). NO shows the next family; YES saves the remote and opens it.
5. On the heat pump remote screen turn the wheel to a setting (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) and press the wheel to change it. Nothing is sent while you change settings; the top row shows SEND* when there are unsent changes.
6. Highlight SEND and press the wheel: the whole state is sent once. "Send OFF now" sends OFF straight away. Press OK to go back.
7. Later, open it from 5. Home Remotes (by name, or By type > Heat pumps / AC). In the GUI Home remotes panel you can stage a state: it appears on the device and is sent only when you press the wheel on SEND.

<!-- section: result -->
### What the result means

"SENT" with the state (for example "ON Heat 21C") means the frame left the device; "Unit state saved" means the device remembers it as the assumed state, "State assumed (toggle)" marks units whose remote sends toggle codes. "NOT SENT" with a reason means the transmit check refused it. "NONE TURNED IT OFF" means no family of that brand worked: nothing was saved. The off timer row shows a note when the unit needs the clock (sync the device clock from the PC first).

<!-- section: next -->
### What to do next

Put the heat pump in a room (Options in Home Remotes or the GUI) and check the range from where you sit with "Send OFF now". If no family works, use Learn a remote: learned heat pump buttons keep working as OFF only.

<!-- feature: ir-rooms -->
## Rooms

**Where to find it:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### What it does

6. Rooms lists your remotes by room: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office and Outdoor (and any room set from a GUI import), each with how many remotes it has, then "No room" and "How to put one in a room". Choose a room to see its remotes, then a remote to open its remote page, the same page as in 5. Home Remotes. The room is stored with each remote in the device's home storage.

<!-- section: when -->
### When to use it

When you have several remotes and think of them by room, for example the lounge TV, soundbar and projector together.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** The remote pages opened from a room send infrared exactly as in 5. Home Remotes: one wheel press per send, nothing sent by itself, the same appliance-type checks. Choosing or changing a room sends nothing. Use it only on your own equipment. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Put a remote in a room: open it in 5. Home Remotes, choose the Options tile, then Room, and choose the room (or No room). "ROOM SAVED" confirms it.
2. Open 5. Infrared, highlight 6. Rooms and press the wheel.
3. Choose a room, then a remote. Send its buttons as in Home Remotes (one wheel press per send); OK goes back.
4. From the GUI (device on the USB cable): Home remotes panel > Remotes on the device > Load list. Each remote has a Room list; changing it saves the room on the device.

![Rooms: the menu item, highlighted](../images/ir-rooms-menu.png)

<!-- section: result -->
### What the result means

Each room shows how many remotes are in it, for example "Lounge (3)". "No remotes here yet." means the room is empty. "Home storage not ready." means the home storage is not mounted (see 9. Settings and the Home info in the GUI); your remotes are not lost.

<!-- section: next -->
### What to do next

Room names stay on your device and in your own backups; they are masked in public reports. Open the remotes you use most from their room every day.

<!-- feature: ir-saved -->
## Saved IR remotes (play)

**Where to find it:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### What it does

Sends an infrared code you captured the way the original remote does: same protocol, same carrier frequency and timing, repeated like a real button press. It shares the list with the Sub-GHz saved remotes.

<!-- section: when -->
### When to use it

To show that a copied IR code works on your own equipment.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits infrared. Use it on your own equipment. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 5. Infrared, highlight 3. Saved Remotes (Play) and press the wheel.
2. Turn to an IR entry and press the wheel: a card opens with Play, Delete and Back. Choose Play to send it.
3. If the equipment did not react, turn the wheel to choose another carrier (36, 38, 40 or 56 kHz) and press the wheel to send it again.
4. Press OK to go back to the list. To remove one entry, open it and choose Delete: "DELETE REMOTE N?" (Click = Yes, OK = No). [Clear All Remotes] removes every IR and sub-GHz entry (the list is shared) only after "Delete all N remotes?" (Click = Yes, OK = No).

**Teach & test** (from the capture card of 1. Capture IR Remote):

5. Press the wheel on the result card, then press the same remote button 2 more times.
6. Press the wheel to start the test, aim the left side of the device at the equipment from 1-2 m (the tested distance) and press the wheel on the SEND card to send one variant.
7. Answer DID THE DEVICE RESPOND? on the device: YES saves the working variant with the remote, NO offers the next variant. Press OK to stop.

![Saved IR remotes (play): the menu item, highlighted](../images/ir-saved-menu.png)

<!-- section: result -->
### What the result means

"IR SENT" shows the protocol, the carrier used and how many frames were sent. "IR PLAY FAILED" shows why nothing was sent. If a raw code only works on one carrier, that is the carrier your remote uses. A raw code that could only be stored in part shows "RAW frame truncated" (marked [!] in the list, "Play (locked)" on its card) and is not sent: capture it again. The GUI panel "Saved remotes on the device" lists the same entries, with a Delete button for each.

Teach & test tries the variants in this order: the decoded protocol, the raw timings, carriers 38, 36, 40 and 56 kHz, 1, 2 or 3 repeats and (raw codes only) receiver compensation 0, 60 or 120 µs. Every send needs a press of the wheel on the device; the GUI only shows the prompts and can cancel. YES saves the variant (marked [T] in the list) and records "replayable (no rolling/auth)": Info for a TV, High when IR controls a door, gate or alarm. If no variant works, nothing is saved and the result says so.

<!-- section: next -->
### What to do next

Infrared cannot be secured; protect security-relevant equipment another way (cover the receiver, disable IR control).

<!-- feature: ir-projector -->
## Test projector IR

**Where to find it:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### What it does

Sends an Epson/BenQ power code and a Sony code to a projector or display.

<!-- section: when -->
### When to use it

To check whether meeting-room projectors can be switched off from the room.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This transmits as soon as you press the wheel. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Aim the left side of the device (where the IR LED is) at the projector, 1-2 m away.
2. Open 5. Infrared, highlight 4. Test Projector IR and press the wheel.
3. Read the card.

![Test projector IR: the menu item, highlighted](../images/ir-projector-menu.png)

<!-- section: result -->
### What the result means

If the projector reacted, anyone in the room can control it.

After sending, the device asks "DID THE TARGET REACT?". Choose YES only if you saw the projector react; only then is the test saved as a result.

<!-- section: next -->
### What to do next

Disable IR control in the projector settings if that matters.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

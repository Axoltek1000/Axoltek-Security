<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC cards and tags (13.56 MHz)

[Back to the guide contents](index.md)

Languages: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

Menu 3 reads access cards, transport cards and tags held against the back of the device, and tells you how easy they are to clone.

<!-- feature: nfc-capture -->
## Capture an NFC badge

**Where to find it:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### What it does

Polls for a 13.56 MHz card for up to 15 seconds, reads its ID and type (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) and saves it (8 slots) with a security verdict. It stops as soon as a card is read; turning the wheel adds +15 s. The reader works with 13.56 MHz cards and tags only (MIFARE, DESFire, NTAG, ISO 14443), not with 125 kHz proximity cards or key fobs.

<!-- section: when -->
### When to use it

To check how secure your own access or transport card is.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only reads. Read only cards you own. Never copy a work badge. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 3. NFC, highlight 1. Capture NFC Badge and press the wheel.
2. Hold the card flat against the back of the device. If nothing is found, move it slowly over the back and edges.
3. Read the card that appears; press the wheel or OK.

![Capture an NFC badge: the menu item, highlighted](../images/nfc-capture-menu.png)

![Capture an NFC badge: the run screen while it works](../images/nfc-capture-run.png)

<!-- section: result -->
### What the result means

The UID and type are shown. In the GUI's analysis list: CLONEABLE or DEFAULT-KEYS is High (the card can be copied), MIFARE Classic without default keys is Medium, DESFire EV2/EV3 is HARDENED (Low). "PN532 not detected" is a reader fault, not an empty result. "NOTHING FOUND" after the full 15 s is not a fault: no 13.56 MHz card was in range. The card says why: "Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges." Many building fobs and older proximity cards are 125 kHz, which this hardware cannot read at all; check the card type with a phone's NFC reader. In the screenshots the card ID (UID) is masked.

<!-- section: next -->
### What to do next

Run 2. MIFARE Key Audit next. For High results, plan a move to DESFire EV2/EV3 cards.

<!-- feature: nfc-keyaudit -->
## MIFARE key audit

**Where to find it:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### What it does

Tries the well-known factory keys on the last card you captured.

<!-- section: when -->
### When to use it

After capturing a MIFARE Classic card.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** It only reads, on your own card. The key itself is never sent to the PC or put in a report. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Capture the card first (1. Capture NFC Badge).
2. Open 3. NFC, highlight 2. MIFARE Key Audit and press the wheel.
3. Keep the card on the back of the device until the card appears. Turn the wheel for +15 s if you need more time.

![MIFARE key audit: the menu item, highlighted](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### What the result means

"MIFARE KEY VULNERABLE!" in red means the card still uses a factory key and can be read and copied. "Default Keys Rejected" is good. STOPPED or a reader fault gives no verdict.

The rejected card now reads "KeyA sector-0 only: 4/4 rejected". Only key A of sector 0 was tried with 4 factory keys, so it does not prove that every sector is safe.

<!-- section: next -->
### What to do next

Ask the card supplier to change the keys or move to DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Saved tags: emulate or clone

**Where to find it:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### What it does

Lists the cards you captured. Picking one makes the device pretend to be that card for 4 seconds; the row after the list writes the first saved card to a blank card.

<!-- section: when -->
### When to use it

To test, on your own reader, whether it accepts a copied card ID.

<!-- section: safe -->
### Is it safe and legal?

> **TRANSMITS.** This acts on other equipment (card emulation and writing). Use it only on your own reader and cards. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 3. NFC, highlight 3. Saved Tags / Play and press the wheel.
2. Turn to a saved tag and press the wheel, then hold the back of the device against your reader within 4 seconds.
3. To clone, choose the row after the tags and hold a blank or magic card on the back.
4. Choose the last row to leave. Caution: [Clear Saved NFC Tags] deletes every saved tag at once, with no confirmation.

![Saved tags: emulate or clone: the menu item, highlighted](../images/nfc-saved-menu.png)

<!-- section: result -->
### What the result means

"NFC READER POLLED!" means the reader talked to the device. If your door or reader accepted it, the system trusts the card ID alone. "NFC TAGS CLEARED" means the Clear row emptied the list.

<!-- section: next -->
### What to do next

Record a High finding and plan stronger cards (DESFire EV2/EV3) and reader settings.

<!-- feature: nfc-reset -->
## Reset the PN532 bus

**Where to find it:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### What it does

Restarts the connection to the NFC reader and the battery gauge.

<!-- section: when -->
### When to use it

When NFC reads say the reader is missing or keep failing.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only restarts the connection. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 3. NFC, highlight 4. Reset PN532 Bus and press the wheel.
2. Read the card and press the wheel.

![Reset the PN532 bus: the menu item, highlighted](../images/nfc-reset-menu.png)

<!-- section: result -->
### What the result means

"PN532 (0x24): ONLINE" means the reader is back. STANDBY means it is still not answering.

<!-- section: next -->
### What to do next

If it stays on STANDBY, reseat the module and run Settings > 16. Hardware Self-Test.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

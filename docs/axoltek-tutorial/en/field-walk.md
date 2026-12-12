<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guided field walk

[Back to the guide contents](index.md)

Languages: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

Menu 8 records radio readings at five checkpoints while you walk around a site.

<!-- feature: walk-checkpoints -->
## Mark and move between checkpoints

**Where to find it:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### What it does

A five-step walk (street boundary, reception, workstations, gate/garage, server room). Marking a checkpoint records the Wi-Fi and Sub-GHz signal levels there.

<!-- section: when -->
### When to use it

During a site walk-around, to see how far signals leak.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. It only records signal levels. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Walk to the checkpoint shown as Active (start with 1. Street Boundary).
2. Open 8. Field Walk, highlight 1. Mark Checkpoint and press the wheel.
3. The measurement takes 5 s (turn for +5 s). Read the card; it names the next checkpoint. Use 2. Next Checkpoint to skip one. In Bluetooth mode, Mark Checkpoint needs Wi-Fi, so the device restarts into normal mode first.

![Mark and move between checkpoints: the menu item, highlighted](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### What the result means

"CHECKPOINT LOGGED!" with the Wi-Fi peak and Sub-GHz level. Strong Wi-Fi at the street boundary means your network is audible outside.

The Wi-Fi value is the strongest reading of one access point measured live at the spot for 5 seconds: the network you selected in the Wi-Fi scan, otherwise the first one in the list. "Target AP not heard here" means it was not received at this checkpoint.

<!-- section: next -->
### What to do next

Mark all five, then read 4. Walk Summary.

<!-- feature: walk-summary -->
## Walk summary and reset

**Where to find it:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### What it does

Shows how many checkpoints are done and the key readings. 3. Reset Walk Log clears all five to start again.

<!-- section: when -->
### When to use it

At the end of a walk, or before a new one.

<!-- section: safe -->
### Is it safe and legal?

**Does not transmit.** Yes. Read the rules in [docs/LEGAL.md](../../LEGAL.md) (section 3) before you use any transmit feature.

<!-- section: steps -->
### Step by step

1. Open 8. Field Walk, highlight 4. Walk Summary and press the wheel.
2. To start over, choose 3. Reset Walk Log instead.

![Walk summary and reset: the menu item, highlighted](../images/walk-summary-menu.png)

<!-- section: result -->
### What the result means

"Completed: N of 5 Checkpoints" with the street Wi-Fi and gate Sub-GHz readings. The GUI reads the same log for the Domain 13 report.

<!-- section: next -->
### What to do next

Commit the wireless findings from the GUI.

---

This guide is part of Axoltek and is licensed under Apache-2.0, like the rest of the documentation (see REUSE.toml). Screenshots are taken from a real device in privacy mode, so addresses, network names and codes are masked, and are shared by every language.

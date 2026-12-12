<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Axoltek device guide (source folder)

Step-by-step, plain-language guides for every function of the Axoltek handheld (firmware v2.9.9),
in the ten GUI languages. Start with the guide in your language:

[English](en/index.md) · [Español](es/index.md) · [Français](fr/index.md) · [Deutsch](de/index.md) ·
[Italiano](it/index.md) · [Português](pt/index.md) · [日本語](ja/index.md) · [한국어](ko/index.md) ·
[简体中文](zh-Hans/index.md) · [繁體中文](zh-Hant/index.md)

The platform GUI opens the same pages from the **Device guide** button on the Wireless tab
(read-only, from a fixed list of languages and pages).

The Axoltek handheld device and its firmware are proprietary and are not part of this repository. The firmware is unpublished and is not covered by the Apache License 2.0. This tutorial and the platform's device integration are licensed under Apache-2.0.

## Layout

- `<lang>/index.md` plus one page per menu module, `getting-started.md` and `war-room.md` (for the
  two non-technical approvers: phone notices, reading a card, Go / No-Go / wait, undo; it describes
  the GUI and the phone, not the handheld, and has no pictures, which are in the GUI user guide
  under `docs/user/<lang>/user-guide.md`). Every language has the
  same pages and the same sections, in the same order. Each function has six parts: what it does,
  when to use it, whether it is safe and legal (transmit functions are flagged and point to
  [docs/LEGAL.md](../LEGAL.md)), the exact button presses, what the result means, and what to do next.
- Hidden markers (`<!-- feature: id -->`, `<!-- section: what -->`) keep the languages aligned;
  `tools/axoltek/tests/test_device_tutorial.py` checks them.
- `images/SHOTLIST.json` lists every screenshot the pages use, with the RPC steps that reach that
  screen. Screenshots are taken from a real device in English and shared by all languages.

## Taking the screenshots

With the device plugged in by USB and the operator present (use your own serial port, for example COMx on Windows or /dev/ttyACM0 on Linux):

```
cd tools
python -m axoltek.rf.tutorial_shots --port <your-serial-port> --shotlist ../docs/axoltek-tutorial/images/SHOTLIST.json --out ../docs/axoltek-tutorial/images
```

The runner only navigates (`ui_goto`), starts receive-only items, presses BACK and stops runs; it
never starts a transmit or protected item. Frames come from the USB-serial-only `screen_capture`
RPC, which the device refuses while a PIN, password, API key or hotspot passphrase is on screen.
Check entries marked `privacy_check` before publishing: they must show no bystander's device name,
network name or hardware address.

Privacy mode: the runner switches the device's privacy mode on for the whole run and off again at
the end, and refuses any frame the device does not confirm as masked (no PNG is written). Masked
values look like `192.168.x.x` (addresses), `WiFi-01` (network names) and `MON 09:41` (the clock
in the header, the same in every shot); hardware addresses, NFC card IDs and Bluetooth names are
masked too (`MAC-01`, `UID-01`, `BLE-01`). Since firmware v2.9.9 the tags are position numbers (list
order or order of first appearance), never derived from the real value; networks that share one
name share one tag.

Bluetooth mode: the BLE shots (`ble-scan-run`, `start-btmode-restart`, `start-btmode-header`) make
the device restart into Bluetooth mode (about 10 s) and restart again into normal mode when they
press BACK, so they use long waits. The runner does not yet reconnect after a restart: if the USB
serial link drops, capture these shots in a separate run with `--only`, after the device is back.
`start-btmode-restart` is marked `best_effort`: the restart card is on screen for well under a
second, so that shot often fails and can be taken by hand (in privacy mode) instead.

Firmware of the screenshots: all 72 PNGs were recaptured on firmware v2.9.9 (build 228a459), with
privacy mode on for the whole run. The run captured every non-Bluetooth shot first and the BLE /
Bluetooth-mode shots last (each Bluetooth-mode shot in its own `--only` run), so only those show the
`BT MODE` chip in the header. Screens that open only after pressing the wheel (the Home Remotes list, Find my
code, Learn a remote, the Saved Remotes Play / Delete / Back card) cannot be captured by the runner,
which never sends `select` and never starts a transmit item, so the pages describe them in text.

Firmware v2.9.7 (Smart Home Assist A2) adds the Infrared menu rows `5. Home Remotes` and
`6. Rooms` (Back moves to row 7). Their two menu shots (`ir-home-remotes-menu`, `ir-rooms-menu`)
were captured on v2.9.9 together with the other Infrared menu shots, so every Infrared menu image
shows the 7-row menu; each is shown at the end of the steps of its feature in all 10 languages. A
shot added for a newer firmware is listed with `"pending_capture": true` (and not referenced by the
pages) until its PNG exists; the tests check that every referenced image exists. The remote pages, Big buttons, the
tester, the aim helper and the range test open only after a wheel press, so the page describes them
in text.

Not captured by the runner: there is no shot of the UNIVERSAL REMOTE category picker, the WHICH
ONE? card, the heat pump / AC remote or its OFF test (these open only after a wheel press, so the
pages describe them in text). `start-btmode-restart` (best effort) currently shows the BLE scan run
screen in Bluetooth mode rather than the short-lived restart card. The text of every page describes
the v2.9.9 behaviour.

Reference unit: the screenshots come from a unit with no MicroSD card fitted, so the self-test
shots show the MicroSD line as FAIL (not fitted).

## Licence

Documentation in this folder is licensed under Apache-2.0, like the rest of `docs/` (see
`REUSE.toml`).

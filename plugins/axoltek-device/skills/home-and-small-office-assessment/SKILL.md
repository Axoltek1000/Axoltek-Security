---
name: home-and-small-office-assessment
description: >-
  Use when the user wants a plain-language security check of their own home or a small
  office (about 1-20 people): home Wi-Fi and router, family or staff laptops and phones,
  smart TVs and other smart-home or IoT gadgets, email domain, backups and passwords.
  Also use for Smart Home Assist on the Axoltek handheld: Find my code, importing remote
  files (Flipper .ir, Pronto, LIRC, IRDB CSV, climate JSON), home remotes, rooms, the
  heat pump / AC remote, the universal-remote library and signed library packs, and the
  transmit safety rules that keep heaters, alarms, gates, garage doors, locks and cars
  out of reach.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Home and small-office assessment

Two jobs live here:

1. **A security check sized for a home or a small office.** Short, Tier 1 (read-only),
   explained in everyday words, with a few clear fixes rather than a long technical list.
2. **Smart Home Assist.** The Axoltek handheld can act as a remote for the user's own TV,
   projector, fan, lights and heat pump. This skill explains how that works and, above
   all, the safety rules around sending signals.

**Preconditions:** `scope-and-authorization` passed (the user owns the home or office,
or has written permission), and work under `safety-ruleset`. Never ask for or store
details about the people who live or work there. In anything you write (findings,
examples, tests, docs) use generic names such as "Home 1", "Lounge", "TV 1"; never real
names, addresses, network names or a description of someone's household.

## Part 1: the home or small-office check

### Step 1: pick the profile

Use `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) with
`data/org-profiles.json` and confirm the choice with the user:

| Profile | When | Report variants | Frameworks | Scan |
|---|---|---|---|---|
| `home` | A household | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | About 1-20 seats | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

Both profiles have every outside connector off (no SIEM, EDR, ticketing or
notifications) and stay at Tier 1 by default. Automatic patching is limited to
workstations and laptops inside an approved window; containment and deception are not
available.

### Step 2: run the checks (route to the specialist skills)

| Area | Route to | Home | Small office |
|---|---|---|---|
| What is on the network (including smart-home gadgets) | `asset-discovery` | Yes | Yes |
| Wi-Fi and router settings | `wifi-assessment`; with the device, `axoltek-device-and-rf-assessment` | Yes | Yes |
| Known weaknesses and missing updates | `vulnerability-scanning`, `patch-and-eol-review` | Yes | Yes |
| Smart TVs, cameras, plugs and other IoT | `ot-ics-and-iot-security` (IoT part) | Yes | Yes |
| Email domain (SPF, DKIM, DMARC) | `email-and-domain-security` | If the home owns a domain | Yes |
| Leaked secrets and passwords | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Yes | Yes |
| AI tools and agents in use | `ai-llm-and-agentic-posture` | Yes | Yes |
| Microsoft 365 / Google accounts | `entra-m365-review` | Optional | Yes |
| What the internet can see | `external-exposure-and-ddos-resilience` | Optional | Yes |
| Backups and ransomware | `backup-and-ransomware-resilience` | Optional | Yes |
| Outside IT helpers and apps | `third-party-and-saas-risk` | No | Yes |

Anything not checked is reported as **"Not assessed"**, never as passed.

### Step 3: report in plain words

Render the `home-plain-language` variant for a household and `executive` for a small
office, each with `it-admin-monday` for whoever does the fixing
(`report-cli-and-variants`, `posture-report-generator`). Lead with the three to five
fixes that matter most, say how long each takes, and avoid jargon. If the user used the
device, the report also carries the Smart Home Assist section (Part 2, step 5).

## Part 2: Smart Home Assist (home remotes)

The device firmware is proprietary and not in this repository (it is unpublished and not
covered by the Apache License 2.0). Everything below is the open platform side in
`tools/axoltek/home/` and the device guide page
`docs/axoltek-tutorial/<lang>/infrared.md`. The PC side never sends a signal: it checks,
stages and uploads over USB, and **every send is a physical wheel press on the device**.

### Step 1: the safety rules (always tell the user)

These rules are enforced on the device and mirrored on the PC by `home/txgate.py`
(`policy`, `pair_gate`), `home/region.py` and `home/raw_policy.py`. Never offer a way
around them, and never describe a workaround.

- **Never: security and access.** Alarms, life-safety equipment, gates, garage doors,
  locks and vehicles never transmit and never pair. Their remotes are classified as
  security, and their raw signals are never stored or shared.
- **Heaters: OFF only from anywhere but the appliance page.** From the GUI, scenes,
  sweeps and every other path, heaters, gas fires, electric blankets, cooking
  appliances, kettles, clothes dryers and irons can only be switched **off**, with a
  verified discrete OFF code. Switching one on needs a physical wheel press on that
  appliance's own page on the device, by someone who can see the appliance. Water
  heaters, EV chargers and pumps need that physical press for every send.
- **Heat pumps / AC** are the "climate" class: the full state (mode, set-point 16-31 C)
  only from the device's heat pump remote screen with a physical press. Sweeps and scenes
  stay OFF-only. There is no ON timer and no schedule; only the unit's own OFF timer.
- **Press to send.** No schedules, LAN, MQTT, Home Assistant, web remote or repeater
  sends in this release. A GUI-typed send needs a typed confirmation.
- **Pairing to radio receivers** is off in this build, and even when enabled it is only
  for climate units, fans, lights, sockets, blinds and doorbells, after a warning, a typed
  confirmation and the PROG / learn button on the appliance.
- **Transmit region.** Sub-GHz sends are checked against the region's band list (for
  example 315 MHz is refused in New Zealand). Changing the region is done over the USB
  cable only: type the region name, then press the wheel on the device. A region that
  differs from the home country shows as a Medium item in the report.
- Use it only on the user's own equipment. Read
  [docs/LEGAL.md section 3](../../../../docs/LEGAL.md) with the user before the first
  send.

### Step 2: add a remote

In the GUI **Home remotes (Find my code, import, installed remotes)** panel, with the
device on USB:

- **Find my code:** choose the appliance and brand (or "I don't know the brand") and
  press **Start on the device**. The device shows one candidate at a time; the user
  presses the wheel to send it and answers YES or NO on the device. It never moves on by
  itself. YES saves the whole remote.
- **Import codes from a file:** choose **Format**, **Appliance type**, **Where the file
  came from** and **Name**, choose the code file (512 KB at most), press **Check file**,
  then **Install on device**. Checking and installing never send anything. Climate JSON
  files are stored for learning only; use the heat pump remote on the device instead.
- **Heat pump / AC:** on the device, `5. Infrared > 2. Universal Remote > Heat pump / AC >
  Full remote set-up`: choose the brand, then one OFF test per model family. If none
  works, use Learn a remote (learned heat pump buttons stay OFF only).
- **Rooms and range:** put a remote in a room (Lounge, Bedroom, Office and so on) and use
  the **Infrared range test (1, 3 and 5 m)** to check it reaches from where the user sits.

### Step 3: licences and where codes come from

`home/bundle.py` decides what may be shared or shipped:

- **IRDB CSV** has its own restrictive licence: the user must tick "I obtained this file
  myself and will use it on my own devices only". IRDB data is never shipped, exported or
  shared.
- Files of unknown origin ("user import") stay on the user's PC and device only. Codes
  the user learned on the device count as their own.
- The shipped universal-remote library in `tools/axoltek/home/data/universal/` lists
  every set's source and licence in `PROVENANCE.csv` and `NOTICE.txt`.

### Step 4: maintainer tools (never download anything)

- `python -m axoltek.home.libdata --check` runs the release checks of the shipped library.
- `python -m axoltek.home.libbuild --out <dir> ...` rebuilds the library from local git
  clones the maintainer made; sources are read as untrusted data and `--exclude-licence
  GPL-3.0-only` gives a permissive-only build.
- `python -m axoltek.home.pack verify <file.axopack>` checks a signed library pack
  (`build` and `keygen` are maintainer-only; the private key stays offline). The device
  refuses every pack until the maintainer has created a release key, and a pack never
  contains heat or security appliance classes.
- `python -m axoltek.home.menu_manifest` checks that the device menu tables match
  `home/menu_manifest.json`.

### Step 5: what reaches the report

`home/report_log.py` keeps rows in `<engagement>/assets/home-assist-log.jsonl`: region
changes, pairings, refused sends (count only), device storage state and an unset device
clock. Every row passes `raw_policy.sanitize_record()` first, so no raw signal timing
ever reaches the log or the report. The report model shows them as the Smart Home Assist
section. Device capture verdicts go through `axoltek-device-and-rf-assessment`.

## Run it with Axoltek

- **GUI path:** org profile picker (`home` or `small-office`), then the normal scan and
  report flow; for Smart Home Assist, the **Home remotes** panel on the Wireless tab
  (`home.title`).
- **Device guide:** `docs/axoltek-tutorial/<lang>/infrared.md` (Find my code, import,
  home remotes, heat pump / AC, rooms).
- **Outputs:** the engagement findings and report; `assets/home-assist-log.jsonl`.
- **Tier:** the check is Tier 1. Each send is a user action on the device and never
  automated.
- **Legal:** [docs/LEGAL.md section 3](../../../../docs/LEGAL.md) (radio and transmit) and
  section 9 (device and firmware licence).

> **Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.

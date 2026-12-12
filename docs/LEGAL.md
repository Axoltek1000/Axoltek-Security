<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Legal notes, acceptable use and licensing position

> **Not legal advice.** This page was written by the project maintainers, who are not
> lawyers. It states facts about the software and points to laws that commonly apply. It does
> not tell you what is legal for you. Laws differ by country and change over time. Get advice
> from a qualified lawyer in your jurisdiction before you rely on any of it, especially before
> you test systems, use radio-transmit features, or offer Axoltek commercially.
>
> **Language.** This page, the licence files and the other legal documents are written in English,
> and only the English text has legal effect. Any translation is an unofficial convenience copy
> (see section 5).
>
> Points marked **(to verify)** are facts we have not yet confirmed against the official source.
> Do not rely on them without checking.
>
> **Project status.** Axoltek is a pre-release community edition, provided "as is" under the Apache
> License 2.0. Read [`../DISCLAIMER.md`](../DISCLAIMER.md) for its status and known limitations.

Contents

1. [Acceptable Use Policy](#1-acceptable-use-policy)
2. [Laws to know about](#2-laws-to-know-about)
3. [Radio, transmit and capture features (handheld device)](#3-radio-transmit-and-capture-features-handheld-device)
4. [Data you will handle and who is responsible](#4-data-you-will-handle-and-who-is-responsible)
5. [AI features](#5-ai-features)
6. [Export controls (flagged for counsel)](#6-export-controls-flagged-for-counsel)
7. [Licence: Apache License 2.0](#7-licence-apache-license-20)
8. [No warranty, no endorsement, trademarks](#8-no-warranty-no-endorsement-trademarks)
9. [Axoltek device and firmware](#9-axoltek-device-and-firmware)
10. [Credentialed (signed-in) collection](#10-credentialed-signed-in-collection)

---

## 1. Acceptable Use Policy

Axoltek is a **defensive** security assessment tool. Like every such tool, it could be misused.
You must comply with the law; we ask every operator to read and acknowledge this policy. The
acknowledgement the GUI asks for is a safety prompt alongside the licence.

**You may use Axoltek only on systems, networks, devices, accounts, cloud tenants and radio
equipment that:**
- you own, or
- you have **written authorisation** to test from the person or organisation who owns or
  controls them, covering the targets, the time window and the kinds of tests.

The platform enforces this design: nothing runs without a `scope.json` naming the approver;
Tier 2 needs an operator approval; Tier 3 needs a typed `AUTHORIZED` confirmation and two
named approvers; radio transmit actions ask for confirmation. These gates **record what you
declare**. They cannot check that your authorisation is real. That responsibility is yours.

**Never use Axoltek to:**
- access, scan or test any system without authorisation;
- disrupt service (denial of service, flooding, destructive tests); these are prohibited at
  every tier;
- obtain, keep or use other people's credentials, including through captive-portal or
  phishing-awareness tests (Axoltek portal tests must not collect passwords);
- watch, track or record people, or intercept private communications;
- jam radio signals, or transmit outside the bands, power levels and conditions allowed where
  you are;
- help anyone else do any of the above.

**Signed-in (credentialed) checks.** Some checks sign in to computers with an account you supply
(Windows over WinRM, Linux over SSH) to read installed software, updates and security settings.
Signing in is a bigger step than scanning from the network, so it needs more:
- a **separate written authorisation** for signed-in access from a person who is entitled to give
  it: the owner of the computers, or someone the owner has delegated in writing. The IT
  administrator who hands you an account is not automatically that person;
- that authorisation recorded in `scope.json` (`authorization`), naming the computers and address
  ranges, the dates it is valid for, and a SHA-256 hash of the signed document (template:
  [`templates/authorization-credentialed-access.md`](templates/authorization-credentialed-access.md));
- separate consent for computers run or hosted by someone else (a managed service provider, a
  hosting or cloud provider) and for personal devices (BYOD);
- a dedicated, read-only account: never a Domain Admin or other all-powerful account;
- the version of this policy you accepted, recorded in the same record (`aup_text_version`), with
  who recorded it and when.

The signed-in checks only read. They never install, change or delete anything, and they refuse to
run for any computer the record does not cover. As with every other gate, they record what you
declare and cannot check that it is true. Section 10 has the details.

**First-run acknowledgement.** The GUI asks each operator to accept this policy once, and
again when it changes.

**Misuse.** The Apache License 2.0 does not restrict what the software is used for, so this policy is
not a licence condition: it describes the use the project supports and the law you must follow.
Unauthorised system access or radio misuse can be a crime in many countries (section 2). We also refuse support for misuse, refuse contributions that make
misuse easier, and cooperate with lawful requests.

---

## 2. Laws to know about

This list is a starting point, not complete.

**New Zealand**
- **Crimes Act 1961**: s249 (accessing a computer system for a dishonest purpose), s250
  (damaging or interfering with a computer system), s251 (making, selling or distributing
  software or other information for committing a crime), s252 (accessing a computer system
  without authorisation); s216B (using an interception device to intercept private
  communications) and related sections.
- **Privacy Act 2020**: the Information Privacy Principles (IPP 1-4 collection, IPP 5 storage
  and security, IPP 9 retention, IPP 11 disclosure, IPP 12 cross-border disclosure) and Part 6
  (notifiable privacy breaches).
- **Privacy Amendment Act 2025**: adds a new IPP 3A. An agency that collects personal information
  **indirectly** (from someone other than the person it is about) must take reasonable steps to
  tell that person about the collection, unless an exception applies. The Act received royal
  assent on 23 September 2025 and IPP 3A has been in force since **1 May 2026**. It applies only
  to personal information collected on or after that date (checked on legislation.govt.nz and the
  Privacy Commissioner's IPP 3A guidance; the transitional section number and the exact
  exceptions are still to verify). A signed-in inventory collects staff names indirectly, so ask
  your lawyer whether IPP 3A applies to your engagement, whether an exception covers it, and
  whether you or the client gives any notice.
- **Radiocommunications Act 1989** and the regulations and General User Radio Licences
  (GURLs) made under it, including the GURL for Short Range Devices. Radio jammers are
  prohibited equipment. Transmitting outside a GURL's bands, power limits or conditions needs
  a licence.
- **Fair Trading Act 1986**: s9 (misleading or deceptive conduct in trade) and s13 (false or
  misleading representations, for example about a service's standard, quality or approval).
  **Consumer Guarantees Act 1993**.

**Why Axoltek is careful about compliance wording.** Saying that a report makes an organisation
"compliant", "certified" or "audited" when it does not could be a misleading representation
under the Fair Trading Act 1986 s9 and s13 (NZ), the Australian Consumer Law s18, or section 5 of
the US FTC Act. That is the legal reason the project runs an automatic wording check over its
code, reports, translations and documents. Axoltek maps findings to controls and produces
readiness evidence. It does not certify anything, and its output is never a formal audit
opinion. See [`COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md).

**United States**: Computer Fraud and Abuse Act (18 U.S.C. 1030); Wiretap Act (18 U.S.C. 2511);
Communications Act 47 U.S.C. 301 and 333 (unlicensed transmission, wilful interference) and
FCC Part 15; Federal Trade Commission Act section 5 (unfair or deceptive practices); state
computer-crime and privacy laws; HIPAA when ePHI is involved.

**United Kingdom**: Computer Misuse Act 1990 (including s3A, making or supplying articles for
use in offences); Investigatory Powers Act 2016; Wireless Telegraphy Act 2006; UK GDPR and Data
Protection Act 2018.

**Australia**: Criminal Code Act 1995 (Cth) Part 10.7 (computer offences); Radiocommunications
Act 1992 (Cth); Privacy Act 1988 (Cth); Telecommunications (Interception and Access) Act 1979;
Australian Consumer Law s18 (misleading or deceptive conduct).

**Mexico**: a new **Ley Federal de Protección de Datos Personales en Posesión de los
Particulares** (LFPDPPP) was published in the Diario Oficial de la Federación on 20 March 2025
and replaced the 2010 law. Points to know:
- **The regulator changed.** The 2024-2025 constitutional and legal reforms dissolved INAI, the
  former data-protection authority. The new law names the **Secretaría Anticorrupción y Buen
  Gobierno** as the authority for personal data held by private businesses (checked against
  secondary sources; the exact article to verify against the official text).
- The law came into force on 21 March 2025. Because the new law has the same name as the 2010
  law, Axoltek always cites it as "LFPDPPP (DOF 2025-03-20)".
- Article numbers for security measures, breach notification and confidentiality in the new law
  are marked "verify" in Axoltek's catalogue until they are confirmed against the official text,
  and the auditor evidence pack marks these rows `ref_status: verify` and adds the note "Some
  legal references are marked as still to be verified." (a per-row label in reports is
  planned). The consolidated text
  shows a later reform published in the DOF on 14 November 2025; what it changed is to verify.
- Whether the 2011 Regulations (Reglamento) still apply in part under the new law is to verify.
- Axoltek shows only its own short summaries of the law's topics, not the legal text.

Ask a Mexican lawyer before you rely on any of this.

**European Union**: GDPR; NIS2 Directive (for organisations you assess); Radio Equipment
Directive; the AI Act (Regulation (EU) 2024/1689) Article 50 transparency duties; the Cyber
Resilience Act (Regulation (EU) 2024/2847) for anyone who supplies the software commercially
(see [`COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md) section 6).

**Why design matters.** Laws such as NZ Crimes Act s251 and UK CMA s3A look at the purpose and
design of a tool and how it is promoted. Axoltek is built and described as an
authorisation-gated defensive tool. Contributors must keep it that way: describe features
neutrally ("RF assessment", "captive-portal awareness test"), not as attack kits.

---

## 3. Radio, transmit and capture features (handheld device)

The handheld **firmware is not in this repository**: it is proprietary and unpublished
(section 9). The host-side control panel (GUI Wireless
tab, `tools/axoltek/rf/device_bridge.py`) and the user tutorial
([`axoltek-tutorial`](axoltek-tutorial/README.md)) **are**. Transmit functions are
confirm-gated in the GUI.

| Feature (action ID) | Band | Transmits? | Current gate | Notes for NZ users (check current GURL) |
|---|---|---|---|---|
| Sub-GHz scan / spectrum view (`subghz_scan`, `spectrum_sweep`) | 300-348, 387-464, 779-928 MHz | No (receive only, `"tx": false`) | None needed | Receiving is generally lawful; do not use it to listen to private communications. |
| Sub-GHz replay (`subghz_tx`) | Frequency of the captured signal | **Yes** | GUI confirmation | Only on your own devices. Only in bands and power allowed for short-range devices (for example 433.05-434.79 MHz and parts of 915-928 MHz). 315 MHz is **not** an NZ short-range-device band. Replaying someone else's remote, alarm or car signal can be an offence. |
| Saved-remote playback (`play_saved_remote`) | As saved | **Yes** | GUI confirmation (via submenu) | Same as replay. |
| IR transmit / universal power-off (`ir_tx`, `universal_remote`) | Infrared (plus a 433.92 MHz OOK sweep in `universal_remote`) | **Yes** | GUI confirmation (`universal_remote` via submenu) | Only your own equipment. Switching off other people's devices can be interference or a nuisance. |
| Captive-portal awareness test (`evil_portal`) | 2.4 GHz Wi-Fi | **Yes** | GUI confirmation | Only for consenting users on your own premises. The portal must not collect passwords. Bystanders may connect: minimise and delete what is logged. |
| Travel router (`travel_router`) | 2.4 GHz Wi-Fi | **Yes** | Typed confirmation (start) | A normal Wi-Fi access point; keep to your own use. |
| Wi-Fi promiscuous counting (`wifi_promisc`, `deauth_frames`) | 2.4 GHz | No (receive) | None | Counts probe requests, EAPOL and deauthentication frames from nearby devices, including bystanders. Check with a lawyer whether this counts as "interception" where you are. Never send deauthentication frames. |
| BLE scan / tracker detection (`ble_scan`, `ble_trackers`) | 2.4 GHz | No (scanning) | None | Records nearby device addresses: personal information in many laws. |
| nRF24 wireless-peripheral exposure check (`nrf24_sweep`) | 2.4 GHz | Receive sweep | None | Only test your own keyboards and mice. |
| Microphone / voice wake (`mic_listen`, `voice_wake`) | Audio | No | User action | Processed on the device; the GUI states nothing is recorded or sent. Recording people's conversations without consent can be an offence. |
| USB modes (`usb_session_*`, `usb_msc_*`, and any USB keyboard/HID test added later) | USB | Acts on the connected computer | Must stay off by default and be enabled only for a live, authorised test session | Only on computers you own or are authorised to test. |

Rules for all transmit features:
- Never transmit to jam or disrupt. Jammers are prohibited in NZ and most countries.
- Do not transmit outside your country's short-range-device bands, power limits and duty
  cycles. Use a shielded enclosure or a lab for anything else.
- Transmit only on and to equipment you own or are authorised to test.
- The GUI server enforces a transmit gate: every transmit request needs a typed confirmation
  and a transmit region from the allowlist (default NZ), and each attempt is written to the
  activity log.

The Axoltek device is a **LilyGO T-Embed CC1101 Plus** running the Axoltek firmware. Any
regulatory certification of the hardware (for example RSM, FCC or CE) belongs to its
manufacturer and does not cover modified firmware behaviour.

---

## 4. Data you will handle and who is responsible

Assessment data usually contains personal information (user names, email addresses, host
names, IP and MAC addresses, sometimes credentials). Under privacy laws:

- **You, or the organisation you work for, are the controller/agency or processor.** The
  Axoltek project is not: it never receives your data, and software itself is never a
  controller or processor.
- The project supplies templates to help: GDPR Article 30 record, DPIA, consultant-client DPA,
  NZ breach procedure, HIPAA guidance (see [`templates/`](templates/)), and retention and
  destruction rules in [`DATA-HANDLING.md`](DATA-HANDLING.md).
- Device scans can capture **bystander** data (MAC addresses, SSIDs, probe requests). Collect
  only what the test needs, hash or truncate identifiers in findings where you can, keep no
  payloads, and destroy the data with the engagement.
- Data leaves your machine only through channels you switch on: cloud AI synthesis, alert
  channels (ntfy, Teams, Slack, SMTP, webhook) and feed updates. A cloud AI provider or a public
  ntfy server outside your country is a cross-border disclosure (NZ IPP 12, GDPR Chapter V).
- HIPAA: Axoltek is not a Business Associate. Whoever runs it on systems with ePHI is
  responsible (see [`templates/hipaa_baa_note.md`](templates/hipaa_baa_note.md)).

**Inventory data from signed-in checks is personal information.** Computer names such as
`JSMITH-LT`, account names, members of the local administrators group, extra accounts with
root rights and software installed for one user can all identify a person. They are personal
information under the NZ Privacy Act 2020 (s7) and the GDPR (Art. 4(1)). The same position
applies as above: you (or your organisation) are the agency, controller or processor; the
project is not. Axoltek helps you keep it small:
- Linux: the full account list is read only to count accounts; only the names of extra accounts
  with root rights are kept in the results. The raw command output is still kept in the evidence
  folder (see [`DATA-HANDLING.md`](DATA-HANDLING.md) section 6).
- Windows: only the names of non-default local administrators are kept (at most 100 per
  computer).
- Names of people in the authorisation record and in the collected data are masked in reports
  and in the auditor evidence pack by default (role and organisation only).
- Collect only what your engagement needs, and destroy it with the engagement
  ([`DATA-HANDLING.md`](DATA-HANDLING.md) sections 2 and 4).

**Vulnerability feed downloads and privacy.** Axoltek can download vulnerability and lifecycle
data from Microsoft (MSRC security update documents), OSV.dev (run by Google) and endoflife.date.
If a tool asked these services about each package it found, the service would learn the
client's software list together with your IP address. That is confidential client information
and may be personal information. So Axoltek works in **bulk mode only**: it downloads whole
monthly documents, whole per-distribution databases and the full product list, and does all
matching on your machine. The only thing a feed service learns is which Linux distribution
families you use (for example "Debian" or "Ubuntu"; release filtering is done on your machine)
and that you downloaded the Microsoft monthly documents. No per-package or per-computer lookup mode exists. If one is ever added, it must be
off by default, need an explicit opt-in, and be added to the DPIA and DPA templates first.
The MSRC, OSV.dev and endoflife.date data is cached locally in `data/intel-cache/msrc/`, `osv/`
and `eol/` and is never shipped with the repository or installers.

---

## 5. AI features

- AI synthesis is **off by default**. `auto` uses only a local Ollama model. Cloud providers
  (Anthropic, Google, OpenAI) need scope consent and an explicit acknowledgement of
  third-party transfer. Identifiers are redacted before any cloud call.
- AI-written text is marked as a hypothesis when it is not backed by evidence. Reports are
  labelled: AI-written sections name the provider and model, and machine-translated text is
  marked (EU AI Act Article 50 transparency duties apply from 2 August 2026).
- AI output can be wrong. A human must review every AI-assisted finding before a report is
  sent.
- Model weights are not bundled; each model has its own licence.

**Translations.**
- **Reports.** When a report is machine-translated, it says so at the top and in the footer:
  "Machine-translated from English. The English version is the reference version; if they
  differ, the English version prevails." The auditor evidence pack always includes the English
  report data (`report-model.json`), so the English reference version is always available. The
  EU AI Act Article 50 label for machine-translated text stays as well. Whether the "English
  prevails" sentence has legal effect in every country is an open question for counsel.
  By default only the headings, labels and catalogue text of a report are translated; the
  finding details stay in English, and every non-English report says so near the top. Machine
  translation of the finding details by a language model is an experimental opt-in
  (`AXOLTEK_LLM_BODY_TRANSLATE=1`); when it is used, the report carries the machine-translation
  label described above.
- **Legal documents** (`LICENSE`, `NOTICE`, `CLA.md`, `TRADEMARKS.md`, `DISCLAIMER.md`, the
  licence texts in `LICENSES/` and this page, including the Acceptable Use Policy) are kept in English. The project may
  publish **unofficial** translations for convenience only. Each one must start with: "Unofficial
  translation for convenience only. Only the English text has legal effect." This follows the
  Free Software Foundation's practice for GPL translations.
- `LICENSE` (the unmodified Apache License 2.0 text) is never changed or translated, and the
  `NOTICE` file and the attribution line in the app and reports ("Based on Axoltek (axoltek.net)")
  are never translated.
- **Framework control titles and hardening rule texts** are kept as English data in
  `data/controls/*.json` and `data/hardening/*.json`, with 9-language display sidecars under
  `data/controls/i18n/` and `data/hardening/i18n/`. They are Axoltek's own short paraphrases,
  not the standards' text, and any translation is of our own paraphrases only, never of a
  standard's wording. Any catalogue without `"title_policy": "own-words-paraphrase"` is never
  translated.
- **Skills and plugin translations** (`plugins/**`) are adaptations of `Apache-2.0` content and
  stay `Apache-2.0`. Community
  translations need the CLA. Translating quoted third-party text (for example CIS Benchmark or
  OWASP material) is an adaptation of that text, so keep quotations out of the skills.

---

## 6. Export controls (flagged for counsel)

The project **does not** claim any export classification. Our working assumptions, for counsel
to confirm:

- The source code in this public repository is intended to be "published" and therefore
  outside the U.S. Export Administration Regulations (EAR 734.3(b)(3) and 734.7). Publicly
  available encryption source code has special rules (EAR 742.15(b)); Axoltek uses standard
  cryptography through the Python `cryptography` library.
- Intrusion-software controls (EAR ECCN 4D004 / 4E001.c, Wassenaar Arrangement Category 4) and
  information-security controls (Category 5 Part 2) are relevant to security tools. Axoltek is
  designed for authorised assessment and does not deliver exploits, but no classification has
  been made.
- New Zealand applies the **NZ Strategic Goods List** (administered by MFAT). Its position on
  the source code and on the handheld device has not been checked.
- **You** are responsible for your own exports and re-exports, including taking the handheld
  device or compiled installers across borders, and for sanctions rules.

---

## 7. Licence: Apache License 2.0

**Decision (owner, 2026-12-11).** Axoltek's own code, documentation and data are licensed under the
**Apache License 2.0** (`Apache-2.0`; the unmodified text is in [`../LICENSE`](../LICENSE), and
[`../NOTICE`](../NOTICE) is the project's notice file). Before that date the project used the
PolyForm Noncommercial License 1.0.0 together with a separate paid commercial licence. That model is
retired: `COMMERCIAL-LICENSE.md` has been removed, and no commercial licence is needed or offered. The
owner was the sole copyright holder when the change was made, which is what allows it (counsel
question C31 in [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) asks for confirmation).

**What Apache-2.0 allows.** Anyone may use, copy, change and share Axoltek, for any purpose,
including at work, in a business, for paying clients and inside other products, free of charge.

**What it asks of anyone who passes on a copy** (Apache-2.0 section 4): include a copy of the licence;
mark files they changed; keep the copyright, patent, trademark and attribution notices in the source;
and pass on the `NOTICE` file. The third-party licences separately require their own notices:
[`../THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md) and the `LICENSES/` folder. Axoltek also asks
(a request, not a licence condition) that the attribution in the app and in reports is kept.

**What it does not cover.**
- **Trademarks (reserved).** The Axoltek name, logo and mascot are trademarks of Axoltek, and all
  rights in them are reserved: Apache-2.0 section 6 grants no right to use them. Unmodified copies, mirrors and forks may keep them. Anyone who distributes or publishes a modified
  version, commercial or not, must use its own name and remove or replace the brand media; a factual
  "Based on Axoltek" statement is fine (see [`../TRADEMARKS.md`](../TRADEMARKS.md)).
- **Brand media (reserved)** (`LicenseRef-Axoltek-Brand-Assets`, all rights reserved;
  `LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`). Users may show the logo as unmodified Axoltek
  software renders it (in the app, generated reports and evidence packs) and share those outputs,
  including with paying clients.
- **`CODE_OF_CONDUCT.md`**, which stays under CC BY 4.0 (adapted from the Contributor Covenant).
- **Third-party material**, which keeps its own licence (section 1 of `THIRD-PARTY-NOTICES.md`).
- **The device firmware**, which is proprietary and unpublished (section 9).

**Patents.** Apache-2.0 section 3 gives every user a patent licence from each contributor for their
contributions; it ends for anyone who sues claiming the work infringes a patent.

**AI-assisted development.** Parts of this project were written with help from AI coding assistants
under the direction of the human maintainer, who designed, reviewed, selected and arranged the work.
(This statement used to be in `NOTICE`; it is kept here so that redistributors do not have to carry
it forward under Apache-2.0 section 4(d). Counsel question C6 covers how it should be worded.)

**Contributions.** Contributions are accepted under a light Contributor License Agreement
([`../CLA.md`](../CLA.md), version 2.0) plus DCO sign-off. Contributors keep their copyright and give
Axoltek a licence that includes the right to sublicense and to offer **future** releases under other
terms. Anything already released under Apache-2.0 stays available under Apache-2.0.

**Open source, and no copyleft bundled.**
- Apache-2.0 is an OSI-approved open-source licence.
- This repository bundles no GPL, LGPL or AGPL third-party code or dataset files. All bundled
  third-party items are under terms that can be shipped with Apache-2.0 code when their notices travel
  with them (MIT, MIT-0, BSD, ISC, PSF-2.0, Apache-2.0, CC0-1.0, public domain, citation-only data
  terms; see [`../THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md) sections 1 and 2). One question
  is open with counsel: the climate profiles use protocol numbers equal to an LGPL-2.1 library's
  enum values (no LGPL text, comments or test vectors remain; this is not a clean-room claim; see
  [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) section 2.5, question C11).
- External security tools with copyleft or vendor licences (for example Nmap, masscan, TruffleHog,
  Nikto, testssl.sh or PingCastle) are **never bundled**: the operator installs and invokes them as
  separate external programs under their own licences (`THIRD-PARTY-NOTICES.md` section 4). How the
  Nmap Public Source License treats the scan runners is open (question C10).
- Data and AI models with non-commercial terms keep those terms. The AI model licence checks still
  refuse non-commercial and research-only models under every built-in policy; that is about each
  model maker's licence, not Axoltek's.

---

## 8. No warranty, no endorsement, trademarks

- **No warranty.** The software is provided "as is", with no warranty or liability of any kind, to
  the extent the law allows (sections 7 and 8 of the Apache License 2.0 in [`../LICENSE`](../LICENSE);
  see also [`../DISCLAIMER.md`](../DISCLAIMER.md)). Some consumer laws cannot be excluded; ask counsel
  how the NZ Consumer Guarantees Act applies to free software and to any paid support.
- **Point-in-time results.** Reports describe what the tool saw when it ran. They are not legal
  advice, an audit opinion, a certification or an attestation.
- **No endorsement.** Naming a framework, regulator, vendor or product does not mean they
  endorse Axoltek. See [`../TRADEMARKS.md`](../TRADEMARKS.md) and
  [`../THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).
- **Compliance claims.** See [`COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md):
  Axoltek is not, and cannot itself be, ISO 27001, SOC 2 or HIPAA "certified".
- **Framework names.** "ISO/IEC 27001", "SOC 2", "PCI DSS" and similar names are used only to say
  which framework a finding is mapped to. No logos are used. Axoltek output must not be called
  any of these: "SOC 2 report", "ROC", "SAQ", "ASV scan", "SoA". Axoltek is not a PCI Approved
  Scanning Vendor (ASV) or Qualified Security Assessor (QSA), and not a CPA firm. Framework
  catalogues hold identifiers and short own-words titles only, never the standard's text.

---

## 9. Axoltek device and firmware

The Axoltek handheld device firmware is **proprietary and unpublished**. It is not part of this
repository and is **not** licensed under the Apache License 2.0. Questions about the device go to
`licensing@axoltek.net`. The platform's device integration code in this repository (GUI device
panels, the device bridge and the user tutorial) is licensed under `Apache-2.0` like the rest of the
repository.

---

## 10. Credentialed (signed-in) collection

Credentialed collection means Axoltek signs in to a computer with an account you supply and runs
a fixed list of read-only commands: Windows over WinRM, Linux over SSH. It reads installed
software, installed updates and security settings, so it can tell you whether a computer really
has a vulnerability instead of guessing from the network.

### 10.1 Why it needs its own authorisation

Signing in with a working password or key is still **access to a computer system**. It is lawful
only when the person entitled to allow that access has allowed it. Having the password is not the
same as having permission. Laws that commonly apply (the section numbers are a starting point;
ask a lawyer where you are):

| Country | Law | What it covers |
|---|---|---|
| New Zealand | Crimes Act 1961 s252 | Accessing a computer system without authorisation, knowing or being reckless about that. Also s249 (access for a dishonest purpose) and s250 (damaging or interfering with a system). |
| United States | Computer Fraud and Abuse Act, 18 U.S.C. 1030 | Accessing a computer "without authorization" or "exceeding authorized access". State laws also apply. |
| United Kingdom | Computer Misuse Act 1990 s1 | Unauthorised access to computer material. Under s17(5), access is unauthorised when the person is not entitled to control that kind of access and has no consent from someone who is. |
| Australia | Criminal Code Act 1995 (Cth) Part 10.7 | Computer offences, including unauthorised access to restricted data (s478.1, to verify) and access with intent to commit a serious offence (s477.1, to verify). State and territory laws also apply. |

### 10.2 Who may authorise it

- **The owner** of the computers (usually the organisation, signed by someone with authority to
  bind it), **or a person the owner has delegated in writing**. Record the delegation reference.
- **The administrator who gives you an account is not automatically entitled** to authorise
  access. Check that the person who signs has that authority.
- **Computers run or hosted by someone else need their own consent:**
  - *Managed by a managed service provider (MSP)*: the client usually owns the computers, but the
    MSP's contract or its own management systems may be involved. Get the client's authorisation
    and, where the MSP's systems or contract are involved, the MSP's consent.
  - *Hosted by a cloud or hosting provider*: the provider's own systems are not the client's to
    authorise. Follow the provider's testing policy, and record consent for any system the
    provider owns.
  - *Personal devices (BYOD)*: the employer usually cannot authorise access to a device it does not
    own. Get the device owner's consent, or leave the device out.
- **Anything not listed in the record is outside the authorisation**, even if it is in the same
  address range.

Exactly who may authorise each of these cases is an open question for counsel.

### 10.3 What Axoltek records and enforces

- The `authorization` record in `scope.json` holds: who authorised (name, role, organisation,
  optional contact), whether they are the owner or a delegate (plus the delegation reference), the
  signed document's reference, date and SHA-256 hash, the start and end of the authorisation, the
  Windows and Linux computers and address ranges with the account label and sign-in method,
  third-party systems with their consent references, the acceptable-use version the operator
  accepted, and who recorded it and when. No passwords or keys go in this record.
- A fill-in template for the signed document is in
  [`templates/authorization-credentialed-access.md`](templates/authorization-credentialed-access.md).
  Have your lawyer review it before you use it.
- Signed-in checks **refuse to start** when: the record is missing or incomplete; it still
  contains the placeholder `REPLACE`; it is not yet valid or has expired; the authoriser is a
  delegate with no delegation reference; a computer is not covered by the record; or a computer
  belongs to a listed third-party system with no consent reference. They also stop when the
  testing window ends or a `STOP` file appears.
- At the start of every signed-in run, Axoltek writes the record's SHA-256 hash into the evidence
  manifest and the activity log, so the report and the auditor pack show which authorisation each
  run relied on.
- These checks record what you declare. They cannot tell whether the authorisation is real or
  whether the person who signed it was entitled to. That remains your responsibility.

### 10.4 Least privilege and safe sign-in

- **Windows.** Use a dedicated read-only account (a JEA constrained endpoint is better still),
  never Domain Admin. Prefer WinRM over HTTPS (port 5986) or Kerberos by computer name. Axoltek
  never changes `TrustedHosts` or any WinRM, firewall or service setting, never uses CredSSP,
  Basic authentication or unencrypted WinRM, and never queries `Win32_Product`. The password is
  passed to the PowerShell helper through its standard input, not through its environment.
- **Linux.** Axoltek uses the system's own OpenSSH client with an SSH key or one approved key in
  an SSH agent. Password sign-in is not supported. Use a dedicated account with no `sudo`, or
  allow only the fixed read-only command list. Administrator (`sudo`) commands are off unless
  **both** the scope file allows them and the operator turns them on for that run. Axoltek never
  types a sudo password. Each computer's SSH host key is approved by the operator before the
  first check; if it changes later, that computer is blocked.
- Only a fixed list of read-only commands runs. Axoltek never reads the contents of password
  files such as `/etc/shadow` (it reads only their permissions) and never reads users' home
  folders.
- Output from the remote computer is treated as untrusted data: its size is capped, it is parsed
  strictly, it is never put into another command, and the usual rules for untrusted text apply
  before any AI summary.
- Passwords, key paths and agent details are never written to the scope file, evidence, findings,
  reports or logs. If one appears in collected output, that output is replaced with
  `[redacted: secret detected]`.

### 10.5 Data collected

Inventory data is personal information (section 4). Retention, destruction, the host-key store
and what goes into the auditor evidence pack are described in
[`DATA-HANDLING.md`](DATA-HANDLING.md) section 6.

### 10.6 Testing one sign-in, and distributed collectors

- **Testing a sign-in on one computer.** The login test uses the same authorisation checks as a
  full run. It is still signed-in access, so it needs the same authorisation, and it leaves an
  evidence record and an activity-log line.
- **Distributed collectors.** When an engagement is split across several collector machines, each
  collector receives a copy of the same `authorization` record and applies the same checks. The
  authorisation must cover every computer that any collector signs in to.

### 10.7 How the project is designed and described

Laws such as NZ Crimes Act s251 and UK CMA s3A look at what a tool is designed and promoted for
(section 2). Signed-in checks are read-only, run a fixed command list, refuse without a recorded
authorisation, and are described as a way to confirm or rule out vulnerabilities on computers you
are allowed to check. Keep any new feature and its description in that spirit. Whether adding
signed-in collection changes that analysis is an open question for counsel.

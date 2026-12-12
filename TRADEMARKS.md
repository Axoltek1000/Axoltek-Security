<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek(TM) Trademark and Brand Guidelines

The Axoltek(TM) name, wordmark, logo, mascot imagery and related visual branding are
**unregistered trademarks** of Axoltek (axoltek.net), the copyright holder named in
[`NOTICE`](NOTICE), and Axoltek reserves all rights in them. No registration is claimed: the marks
are shown with (TM), never with (R).

The source code in this repository is licensed under the Apache License 2.0 (`Apache-2.0`).
**The licence does not grant any right to use the Axoltek trademarks or branding**: section 6 of
the Apache License 2.0 ("Trademarks") says it "does not grant permission to use the trade names,
trademarks, service marks, or product names of the Licensor, except as required for reasonable and
customary use in describing the origin of the Work and reproducing the content of the NOTICE file".
These guidelines explain what that means in practice.

---

## 1. Permitted uses

You may, without asking:
- Truthfully say that your project is "compatible with Axoltek" or "works with the Axoltek
  Autonomous Security Suite".
- Truthfully say, in plain text, that your project or fork is "Based on Axoltek" or uses Axoltek
  source code under the Apache License 2.0. This factual attribution is welcome, and keeping the
  [`NOTICE`](NOTICE) file as Apache-2.0 section 4(d) requires is not a trademark use.
- Use the word "Axoltek" in news, reviews, education, research papers or technical analysis
  that refer to the project.

## 2. Uses that need written permission

Without written permission you may NOT:
- Use the Axoltek name, logo or mascot in the name of your company, product, service, domain
  name or social-media handle.
- Change the Axoltek logo or combine it with other marks.
- Distribute or publish a modified version under the name "Axoltek". **Anyone who distributes or
  publishes a modified version, commercial or not, must use a different, non-confusing name,
  remove or replace the brand media (section 3a), and mark it as modified** (Apache-2.0 section
  4(b) separately requires modified files to carry prominent notices that you changed them). An
  unmodified copy, mirror or fork (for example a GitHub fork you have not changed) may keep them.
  Do not present a fork as an official Axoltek release, or say or imply that the Axoltek
  maintainers reviewed, approved or support it.
- Use the marks in a way that suggests endorsement, sponsorship, certification or approval by
  the Axoltek project.

## 3. Brand enquiries

Ask for permission or co-branding assets at **`brand@axoltek.net`**.

## 3a. Brand media in this repository

The banner, feature grid, war-room story, teaser video, preview image and logo files in
[`docs/assets/brand/`](docs/assets/brand/), the Axoltek logo files in `docs/assets/`, and the logo copy in
`tools/assets/axoltek-logo-b64.txt` that the app and the report renderer embed are **brand media**. The guided-tour
screenshots in `tools/axoltek/tutorial/img/` and the sample reports in `examples/` are Apache-2.0, but the logo and
mascot shown in them stay brand media (REUSE.toml marks them `Apache-2.0 AND LicenseRef-Axoltek-Brand-Assets`).

- They are **reserved (all rights reserved)**: the Apache License 2.0, and any other licence that
  covers the source code, grants no right to use them. Their terms are in
  [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](LICENSES/LicenseRef-Axoltek-Brand-Assets.txt) (all rights
  reserved), and [`REUSE.toml`](REUSE.toml) marks them with that licence identifier.
- The images and video are artwork created with AI-assisted tools under Axoltek's direction, selected and arranged
  by Axoltek, and used by Axoltek as brand assets. Whatever copyright protection applies to them is reserved, and
  in any case they show the Axoltek name, logo and mascot, which are Axoltek trademarks.
- You may show them unmodified as part of an unmodified copy, mirror or fork of this repository, and in news,
  reviews, education or research about the project.
- You may show the logo and mascot as unmodified Axoltek software renders them (in the app, in the reports and
  evidence packs it generates, and in screenshots of it), and share those outputs with anyone, including your
  clients and for commercial purposes.
- Any other use needs written permission from `brand@axoltek.net`.
- **A modified version that you distribute or publish must remove or replace them** and must not use the Axoltek
  name, logo or mascot as its own (see section 2 and [`NOTICE`](NOTICE)).

---

## 4. Third-party marks used in this project

This repository names many third-party products, services, standards and organisations so that
users know what the tool interoperates with or maps to. Those names are used **only to identify
them** (nominative fair use). In particular:

- All other trademarks, service marks and logos are the property of their respective owners.
- **Axoltek is not affiliated with, sponsored by or endorsed by** Google (including OSV.dev),
  Mandiant, Microsoft, Amazon Web Services, Anthropic, OpenAI, Meta, CrowdStrike, Splunk, Tenable,
  Qualys, Rapid7, Netwrix, Hak5, LilyGO, Espressif, The MITRE Corporation, the Center for Internet
  Security, ISO, IEC, AICPA, PCI Security Standards Council, NIST, OWASP, FIRST, CISA, Deciso B.V. (OPNsense), Canonical,
  Red Hat, Software in the Public Interest (Debian), SUSE, Alpine Linux, endoflife.date, Fortune
  Media, or any government agency or vendor named in this repository.
- "Claude" is a trademark of Anthropic. The Claude Code plugins in `plugins/` are community
  plugins built by the Axoltek project; they are not made or endorsed by Anthropic.
- ATT&CK(R) and ATLAS(TM) are marks of The MITRE Corporation. CIS Controls(R) is a mark of the
  Center for Internet Security. DuckyScript is a mark of Hak5. Fortune 500(R) is a registered
  mark of Fortune Media. CIS Benchmarks is a mark of the Center for Internet Security.
- "PCI DSS" is a mark of PCI Security Standards Council, LLC. Ubuntu is a registered trademark of
  Canonical Ltd. Red Hat is a trademark of Red Hat, Inc. Debian is a registered trademark of
  Software in the Public Interest, Inc. SUSE and openSUSE are trademarks of SUSE LLC.
- "SOC 2", "PCI DSS" and "ISO" are used **nominatively only**, to say which framework a finding
  is mapped to. Axoltek output is never called a "SOC 2 report", "ROC", "SAQ", "ASV scan" or
  "SoA", and Axoltek is not a PCI Approved Scanning Vendor or Qualified Security Assessor.
- The project uses **plain-text names only** and does not ship third-party logos.

The full list of third-party marks is in [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)
section 7, and the required attribution strings are in section 8 of the same file.

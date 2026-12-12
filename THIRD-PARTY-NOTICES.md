<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Third-Party Notices and Attribution Inventory

This file lists every third-party component, dataset, specification and name that the
Axoltek Autonomous Security Suite bundles, downloads, calls or refers to, with the licence
and the attribution its owner asks for. It is grouped by how the item reaches you:

1. [Bundled in this repository](#1-bundled-in-this-repository)
2. [Bundled in installers built from this repository](#2-bundled-in-installers-built-from-this-repository)
3. [Fetched at runtime by the operator](#3-fetched-at-runtime-by-the-operator)
4. [Invoked but never bundled (external tools)](#4-invoked-but-never-bundled-external-tools)
5. [Standards, frameworks and threat-knowledge bases referenced](#5-standards-frameworks-and-threat-knowledge-bases-referenced)
6. [Fonts, model weights and device firmware](#6-fonts-model-weights-and-device-firmware)
7. [Third-party trademarks](#7-third-party-trademarks)
8. [Required attribution strings (verbatim)](#8-required-attribution-strings-verbatim)
9. [Full licence texts](#9-full-licence-texts)

Axoltek's own code, documentation and data are licensed under the Apache License 2.0 (`Apache-2.0`; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). The third-party items below keep their own licences; Apache-2.0 does not change them.
Licence statements below are the maintainers' good-faith reading of each upstream's terms on
2026-11-28; check the upstream before you redistribute. This file is not legal advice
(see [`docs/LEGAL.md`](docs/LEGAL.md)).

Machine-readable licensing for every file is in [`REUSE.toml`](REUSE.toml) and the SPDX headers,
with the licence texts in [`LICENSES/`](LICENSES/). A machine-readable inventory of every third-party
package, tool, model, PowerShell module and CI action, with its redistribution status, obligations and
any conflict, is [`data/legal/third-party-inventory.json`](data/legal/third-party-inventory.json),
reviewed in [`docs/legal/LEGAL-REVIEW.md`](docs/legal/LEGAL-REVIEW.md). A test fails when a new
dependency has no entry there.

---

## 1. Bundled in this repository

| Component | Owner | Licence | Where | Obligation and how it is met |
|---|---|---|---|---|
| **Feather icons** (about 14 SVG paths: settings, help-circle, download, search, external-link, refresh-cw, tool, lock, cpu, terminal, file-text, activity, target) | Copyright (c) 2013-2017 Cole Bemis | MIT | Inline SVG in `tools/gui_server.py` | Keep the copyright and MIT permission notice: full text in [section 9.1](#91-mit-licence-feather-icons). |
| **Natural Earth** coastline geometry (simplified) | Natural Earth (naturalearthdata.com) | Public domain | `tools/axoltek/report/_worldgeo.py` | None required. Courtesy credit given: "Made with Natural Earth. Free vector and raster map data @ naturalearthdata.com." |
| **Geolocation seed** (synthetic rows, not DB-IP data) | Axoltek | Apache-2.0 | `data/intel-cache/geoip_db.json` | The 9 bundled rows are hand-made for offline demos and tests (documentation ranges such as 198.51.100.0/24 and illustrative city coordinates). DB-IP Lite data that an operator downloads at runtime is CC BY 4.0: its attribution string ([section 8](#8-required-attribution-strings-verbatim)) is shown on every generated map (`tools/axoltek/report/map.py`). |
| **CISA KEV** seed (5 real catalogue rows, for example CVE-2021-44228) | U.S. Cybersecurity and Infrastructure Security Agency | Public domain (U.S. Government work); REUSE label CC0-1.0 | `data/intel-cache/cisa_kev.json` | No licence duty. Source credited; no CISA endorsement is implied. |
| **FIRST EPSS** seed (a few real published scores) | FIRST.org, Inc. | Free use with citation (`LicenseRef-FIRST-EPSS`, text in `LICENSES/`) | `data/intel-cache/epss.csv` | Citation string in [section 8](#8-required-attribution-strings-verbatim). |
| **abuse.ch Feodo Tracker / ThreatFox** seeds (documentation-range IPs only) | abuse.ch (live feeds) | Not applicable to the seeds: their rows are synthetic documentation-range addresses with private-use AS numbers and `-sample` host names (Axoltek, Apache-2.0). The live abuse.ch feeds an operator downloads are CC0 1.0 (section 3) | `data/intel-cache/feodo_tracker.json`, `data/intel-cache/threatfox.json` | None required; abuse.ch credited as the source of the live feeds. |
| **Tor exit list** seed (documentation-range IPs only) | The Tor Project (Tor Metrics) | Not applicable to the seed: its rows are synthetic documentation-range addresses (Axoltek, Apache-2.0). The licence label of the live Tor Metrics list is an open item (2026-11-22) | `data/intel-cache/tor_exit_nodes.txt` | Credited to The Tor Project either way. |
| **Cloud IP-range** seed (a few prefixes from the providers' published files) | Respective cloud providers | Vendor-published data (`LicenseRef-Vendor-Published-Data`, text in `LICENSES/`) | `data/intel-cache/cloud_ranges.json` | Names used for identification only. |
| **Universal-remote infrared code library**, `all.bin`: 494 shipped permissive and Axoltek-authored sets (zero GPL/LGPL sets). Per source id (as used in `NOTICE.txt` / `PROVENANCE.csv`): `[mit-community]` MIT community climate code tables (source id `smartir` in `PROVENANCE.csv`), 404 sets (MIT); `[ha-irp]` Home Assistant infrared-protocols tables, 26 sets (MIT); `[flipper-irdb]` Flipper-IRDB files created at or after commit 2319685, 50 sets (CC0-1.0); `builtin` Axoltek's own sets from `tools/axoltek/home/codelib.py`, 14 sets (Apache-2.0) | Flipper-IRDB contributors; Copyright (c) 2019 Vassilis Panos (the MIT community tables, as stated in `LICENSES/mit-community.txt`); Copyright (c) 2026 Home Assistant Team; Axoltek | MIT; CC0-1.0; Apache-2.0 | `tools/axoltek/home/data/universal/` and every `.axopack` library pack built from it | `NOTICE.txt`, `PROVENANCE.csv` (source, licence, file and commit for every set) and `LICENSES/` travel with the data; each pack's `NOTICE.txt` carries the full licence texts. Only allowlisted permissive and Axoltek sources are packed (`bundle.source_decision`); GPL-3.0-only sets and import-only data (irdb-local, `_Converted_`, pre-CC0 files, user imports) are excluded by default and never packed in public builds. |
| **tuya-local** device descriptors (PC side, structurally filtered) | The tuya-local contributors | MIT | Planned PC-side imports only (no data bundled yet) | MIT notice kept with any packed descriptor; security sections (locks, alarms, sirens, garage / gate covers, gas valves) are never imported. |

Everything else in the repository (code, skills, templates, catalogues, detections, sample
engagement) is original Axoltek work under Apache-2.0, apart from the short framework
identifiers described in section 5, the brand media (`LicenseRef-Axoltek-Brand-Assets`, all rights reserved;
see [`TRADEMARKS.md`](TRADEMARKS.md)) and `CODE_OF_CONDUCT.md` (CC-BY-4.0).

**Compatibility with Apache-2.0.** Every item bundled in this repository or in the installers is under a
licence that can be combined with Apache-2.0 when its notices travel with it: MIT, MIT-0, BSD, ISC, PSF-2.0,
Apache-2.0, CC0-1.0, public domain, citation-only data terms (FIRST EPSS) and vendor-published facts. No GPL,
LGPL or AGPL file is bundled. Copyleft and vendor-licensed tools (section 4, including Nmap under the NPSL) are
separate programs that the operator installs and runs; they are never bundled and keep their own terms. Data
or models with non-commercial terms keep those terms whatever licence Axoltek's code uses. Open questions are
listed in [`docs/legal/LEGAL-REVIEW.md`](docs/legal/LEGAL-REVIEW.md) section 6.

## 2. Bundled in installers built from this repository

The installers are **not** in the repository. When the maintainer builds one with
`tools/packaging/build-windows.ps1`, `build-deb.sh` or `build-pkg.sh`, the installer
redistributes the items below. Each build script stages the root legal files (`LICENSE`,
`NOTICE`, `THIRD-PARTY-NOTICES.md`, `TRADEMARKS.md`, `DISCLAIMER.md`, `CLA.md`,
`SECURITY.md` and `LICENSES/`) and copies every bundled package's own licence files into
`LICENSES/third-party/` (`tools/packaging/collect_licenses.py`). The authoritative version pins are
the hash-locked `tools/packaging/runtime-requirements.txt`; the table below mirrors it on 2026-11-22.

| Component | Version pin | Licence | Notes |
|---|---|---|---|
| CPython embeddable runtime (Windows) | 3.13+ security-patch release (version + SHA-256 recorded at build in `bundled-runtime-windows.json`) | PSF-2.0 | Includes OpenSSL (Apache-2.0), libffi (MIT), zlib (Zlib), bzip2, xz/liblzma, SQLite (public domain), expat (MIT), Tcl/Tk not included in the embeddable zip. CPython's own `LICENSE.txt` lists them and must ship with the installer. |
| jinja2 | 3.1.6 | BSD-3-Clause | Copyright holders as stated in the package LICENSE file |
| markupsafe | 3.0.4 | BSD-3-Clause | Copyright holders as stated in the package LICENSE file |
| jsonschema | 4.26.0 | MIT | Copyright holders as stated in the package LICENSE file |
| jsonschema-specifications | 2025.9.1 | MIT | Copyright holders as stated in the package LICENSE file |
| attrs | 26.1.0 | MIT | Copyright holders as stated in the package LICENSE file |
| referencing | 0.37.0 | MIT | Copyright holders as stated in the package LICENSE file |
| rpds-py | 0.30.0 (Python < 3.11) / 2026.9.1 (Python 3.11+) | MIT | Compiled from Rust; the wheel statically links Rust crates (mostly MIT / Apache-2.0) whose notices are in the wheel's licence files. |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | Wheels statically link OpenSSL (Apache-2.0) and Rust crates (mostly MIT / Apache-2.0); the wheel's licence files ship in `LICENSES/third-party/`. |
| cffi | 2.1.1 | MIT-0 (as declared in the package metadata) | Dependency of cryptography (CPython only). |
| pycparser | 3.11 (Python < 3.11) / 3.12 (Python 3.11+) | BSD-3-Clause | Dependency of cffi. |
| typing-extensions | 4.16.0 (Python < 3.13 only) | PSF-2.0 | |
| dnspython (optional, not bundled by default) | as installed | ISC | Imported only when present. |
| Inno Setup installer stub (Windows `.exe` only) | version used at build | Inno Setup License (Jordan Russell and Martijn Laan) | The setup stub compiled into the Windows installer. |
| pyserial (optional, device bridge only) | as installed | BSD-3-Clause | Copyright holders as stated in the package LICENSE file. Used by `tools/axoltek/rf/device_bridge.py` when present. |

pytest is a test-only dependency (MIT) and is
not bundled in installers. The Windows installer also redistributes CPython's own `LICENSE.txt`
(copied into `LICENSES/third-party/`).

## 3. Fetched at runtime by the operator

These are downloaded by the operator's own installation, on the operator's command, and are
**not redistributed** by this project. The operator is responsible for each source's terms.

| Source | Licence / terms | What we do |
|---|---|---|
| NVD CVE feeds and API (NIST) | Public domain; NVD API terms of use | Show the NVD notice in [section 8](#8-required-attribution-strings-verbatim). |
| CISA KEV catalog | Public domain | Credit CISA; no endorsement. |
| FIRST EPSS | Free use with citation | EPSS citation in reports. |
| abuse.ch feeds | CC0 1.0 | Credit abuse.ch. |
| DB-IP Lite | CC BY 4.0 | DB-IP attribution in reports and maps. |
| Tor exit list | Tor Metrics terms (verify) | Credit The Tor Project. |
| Government advisories (NCSC NZ, ASD/ACSC, Canadian Centre for Cyber Security, NCSC UK and others) | Mostly CC BY 4.0 (NZ, AU), Open Government Licence (CA, UK); check each publisher | Cached for the operator's offline use only. When a report quotes an advisory it must credit the publisher with title, URL and date. |
| Vendor threat-research posts (for example Google Threat Intelligence Group / Mandiant blogs) | Publisher copyright, all rights reserved | Cited by title, URL and date only; Axoltek text paraphrases them in its own words and does not copy them. |
| Microsoft MSRC CVRF API (Security Update Guide) | Microsoft Terms of Use / MSRC API terms (**verify**, counsel Q18) | Monthly CVRF documents downloaded in bulk into `data/intel-cache/msrc/` (gitignored, never bundled); reports cite derived facts only (CVE IDs, KB numbers, fixed builds). MSRC attribution string in [section 8](#8-required-attribution-strings-verbatim) when used. |
| OSV.dev ecosystem dumps | Per contributing source (for example GitHub Advisory Database, PyPI and Go databases CC BY 4.0; RustSec CC0 1.0; AlmaLinux MIT; Rocky Linux BSD; Alpine SecDB and Ubuntu CC BY-SA 4.0; Debian not stated) | Ecosystem zips downloaded in bulk into `data/intel-cache/osv/` and matched locally (no per-package queries by default); each record keeps its `source`. OSV strings in section 8 when used. |
| Red Hat security data (CSAF / OVAL, also via OSV.dev) | CC BY 4.0 | Runtime only. If a seed is ever bundled, add `LICENSES/CC-BY-4.0.txt` and a REUSE annotation. Red Hat string in section 8 when used. |
| Ubuntu security data (Canonical, via OSV.dev) | Listed by OSV.dev as CC BY-SA 4.0 (**verify**; ShareAlike could bind a redistributed adapted database) | Runtime only; never in signed distributed bundles until confirmed. Ubuntu string in section 8 when used. |
| Debian Security Tracker (via OSV.dev) | Not stated (**verify**) | Runtime only. Debian string in section 8 when used. |
| Alpine SecDB (Alpine Linux, via OSV.dev) | Listed by OSV.dev as CC BY-SA 4.0 (**verify**; ShareAlike could bind a redistributed adapted database) | Runtime only; never in signed distributed bundles until confirmed. Alpine Linux string in section 8 when used. |
| SUSE / openSUSE security data (via OSV.dev) | Not stated (**verify**) | Runtime only; never in signed distributed bundles until confirmed. SUSE / openSUSE string in section 8 when used. |
| endoflife.date all-products feed | MIT | Full product list downloaded into `data/intel-cache/eol/` (never only the products found on hosts). endoflife.date string in section 8 when used. |
| ProjectDiscovery nuclei templates | MIT | Downloaded by nuclei itself; never redistributed. |
| LLM model weights (via Ollama) | Each model's own licence (for example Llama 3 Community Licence, Gemma Terms of Use, Apache-2.0 for Mistral Small) | Pulled by the operator; never bundled. A hosted or commercial deployment that runs these models takes on each model licence's own duties (for example the Llama Community Licence "Built with Llama" attribution and its acceptable-use policy). Some models in the hardware recommender's catalogue are **non-commercial or research-only** (Cohere Command A: CC BY-NC 4.0; Mistral Large 2: Mistral Research License) and must not be used commercially; every built-in AI policy profile refuses them, so they are never recommended, selected or downloaded. Each catalogue entry records its maker's licence, a `commercial_use` value and a plain note (`data/model-catalog.json`); the per-model review is in `data/legal/third-party-inventory.json`. |

## 4. Invoked but never bundled (external tools)

The platform can install (through winget, choco, scoop, apt, brew, pipx, the PowerShell Gallery
or go, an official GitHub release download, or the publisher's own signed installer, whose URL
and SHA-256 are pinned in `tools/tools.json`, fetched on the operator's own machine and never
redistributed by Axoltek) and call the tools below. They are **not** shipped in this repository
or its installers, so their licences do not attach to Axoltek's code, but **you** must follow
them when you install and use them. The GUI shows each tool's licence in its install steps (i)
and in the one-click install confirmation. The full catalogue with URLs is `tools/tools.json`;
its `license` field is authoritative for every tool, including the ones that can be installed
with one click (for example Subfinder, httpx and naabu (MIT) and Amass (Apache-2.0) from their
GitHub releases, and Grype and Syft (Apache-2.0) and Gitleaks (MIT) through winget). The table
below lists the tools whose terms need particular attention, plus nuclei and TruffleHog, which
the one-click installer can fetch from their official releases.

**Version pins.** Every entry that installs from a registry or a release channel (winget,
pip/pipx, the PowerShell Gallery, Go, git tags, and official release and installer downloads)
is pinned to a reviewed release (checked against the official releases on 2026-11-27), so no
install asks for the "unpinned" confirmation. For example: Nmap 7.993 (official
Windows installer), nuclei 3.11.1, Subfinder 2.17.0, httpx 1.12.0, naabu 2.7.0, TruffleHog
3.100.1, Amass 5.1.3, ZAP 2.17.0, Trivy 0.76.2, Grype 0.122.1, Syft 1.57.2, Gitleaks 8.30.1,
Kubescape 4.0.21, OSV-Scanner 2.7.1, testssl.sh 3.2.5, Nikto 2.6.1 (git),
CALDERA 5.3.0, Dependency-Check 13.0.0, sigma-cli 4.0.1, Scout Suite 5.14.0, Prowler 5.53.0,
garak 0.17.1, PyRIT 1.2.1, Semgrep 1.187.0, Checkov 3.4.11, Certipy-AD 5.1.0, promptfoo
0.126.0, ScubaGear 2.0.0, Maester 2.3.0 and Invoke-AtomicRedTeam 2.3.0. Distribution and
community packages (apt, snap, brew, Chocolatey, Scoop) are not version-pinned by Axoltek: they
install whatever version that channel currently carries, which can be older than the pins above
(for example some tools such as masscan, hashcat, John the Ripper, Aircrack-ng and Kismet install
only that way; Lynis on Linux too, because its audits run as root: its pinned 3.1.7 tag is only a
manual (i) option, cloned as root into `/opt/lynis`). Gophish publishes no checksums file, so it is never a one-click install: its (i)
steps compare the download with the SHA-256 values in the release notes.

| Tool | Owner | Licence | Note for users |
|---|---|---|---|
| Nmap | Nmap Software LLC / Insecure.Com | Nmap Public Source License (NPSL) | Redistributing Nmap, or software "designed specifically to execute Nmap and parse the results", inside a proprietary product needs an Nmap OEM licence. How the NPSL applies to the Axoltek scan runners (which invoke Nmap and parse its XML) is **under review**; see `docs/legal/LEGAL-REVIEW.md` section 2.4 and question C10. |
| Eclipse Temurin 17 JRE (installed by winget as a dependency of the ZAP package) | Eclipse Foundation / Adoptium | GPL-2.0-with-Classpath-exception | Installed by winget, not by Axoltek. |
| Semgrep | Semgrep, Inc. | LGPL-2.1-or-later for the CLI; the Semgrep Registry rules are under the separate Semgrep Rules License v1.0, which restricts some commercial and SaaS use | Check the rules licence before using registry rules for clients or in a hosted service. Pinned 1.187.0 (pipx). |
| Npcap (installed by the Nmap Windows installer) | Nmap Software LLC | Npcap License (free edition: no redistribution, limited number of installations; OEM edition for commercial redistribution) | The Nmap installer offers Npcap; you accept its licence in that installer. Axoltek never installs or redistributes Npcap itself. |
| masscan | Robert Graham | AGPL-3.0 | |
| TruffleHog | Truffle Security | AGPL-3.0 | |
| testssl.sh | Dirk Wetter and contributors | GPL-2.0-only | Pinned git tag v3.2.5. |
| Nikto | Chris Sullo / CIRT.net | GPL-3.0 for the code (COPYING); the scan databases have separate, non-GPL terms that restrict redistribution | Pinned git tag 2.6.1; distribution packages may be older (2.1.5). |
| ScoutSuite | NCC Group | GPL-2.0 | |
| Lynis | CISOfy | GPL-3.0 | |
| Wazuh | Wazuh, Inc. | GPL-2.0 | |
| DeTT&CT | Rabobank | GPL-3.0 | |
| Steampipe CLI | Turbot HQ, Inc. | AGPL-3.0 for the CLI (relicensed in 2023); plugins mostly Apache-2.0. **Verify** for the version you install. | |
| hashcat | Jens Steube and contributors | MIT | |
| nuclei | ProjectDiscovery, Inc. | MIT | |
| PingCastle | Netwrix (formerly Vincent Le Toux) | Proprietary. The free "Basic" licence covers auditing your **own** organisation (internal or non-profit use). Auditing third parties, MSSP or other commercial service use needs a paid licence from the vendor. | The GUI and docs must say this to MSSP users (open item for the platform). |
| Commercial scanners (Nessus/Tenable, Qualys, Rapid7, Burp Suite Pro and others) | Their vendors | Proprietary | Referenced only for interoperability (`commercial_reference_only`); never installed automatically. You need your own licence. |

## 5. Standards, frameworks and threat-knowledge bases referenced

Axoltek refers to these by **identifier and short own-words title**, for interoperability
and mapping, and does **not** reproduce their text. Each catalogue in `data/controls/` has a
`source`, `attribution` and `alignment_note` field that says this.

| Work | Owner | Licence of the work | How Axoltek uses it |
|---|---|---|---|
| MITRE ATT&CK(R) and MITRE ATLAS(TM) | The MITRE Corporation | ATT&CK Terms of Use (royalty-free licence with notice); ATLAS similar | Technique IDs and short names. Notice in [section 8](#8-required-attribution-strings-verbatim). |
| CIS Controls(R) v8 | Center for Internet Security, Inc. | Copyright (CIS Controls v8 published under CC BY-NC-ND 4.0; no CIS text reproduced) | Control numbers only, with Axoltek's own short paraphrases; Axoltek scope notes are in a separate `axoltek_scope` field. No official CIS control titles or safeguard text. |
| ISO/IEC 27001:2022, ISO/IEC 42001 | ISO and IEC | Copyright, all rights reserved | Clause and Annex A IDs only, with own-words paraphrases. |
| ISO/IEC 27002:2022 | ISO and IEC | Copyright, all rights reserved | Pointer only: the ISO/IEC 27001 Annex A IDs are the same control numbers that 27002 explains. No 27002 guidance, attribute tables or text is used; obtain the standard from ISO or your national standards body. |
| AICPA Trust Services Criteria (SOC 2), full set of 61 criteria (CC1.1-CC9.2 and the A, C, PI and P series) | AICPA | Copyright | Criterion IDs only, with own-words titles of at most 90 characters; no criterion text and no points of focus. Output is never a "SOC 2 report". |
| PCI DSS v4.0.1 | PCI Security Standards Council, LLC | Copyright; "PCI DSS" used nominatively | 12 principal requirements, sub-requirement numbers and scan-relevant requirement numbers, with own-words titles. No requirement text, testing procedures or guidance. Not an ASV scan, QSA assessment, ROC or SAQ. Counsel Q15. |
| New Zealand Privacy Act 2020 (IPP1-IPP13, IPP3A reference to verify) | New Zealand Government | Crown copyright; New Zealand legislation may be reproduced | Principle and section numbers with own-words titles. Not a legal interpretation. |
| Mexico, Ley Federal de Protección de Datos Personales en Posesión de los Particulares (LFPDPPP, DOF 2025-03-20) | Estados Unidos Mexicanos (Cámara de Diputados publishes the official text) | Federal legislation (reuse of the legal text to verify, counsel Q21) | Principle-based IDs and own-words English titles; article references marked "verify". Not a legal interpretation. |
| NIST CSF 2.0, NIST AI RMF, NIST SP 800-series | NIST | Public domain (U.S. Government work) | IDs and paraphrased titles. |
| HIPAA Security Rule (45 CFR Part 164) | U.S. Government | Public domain (statute/regulation) | Section numbers and paraphrases. |
| GDPR (Regulation (EU) 2016/679) | European Union | EU legislation, reuse permitted with source credit | Article numbers and paraphrases. |
| NZISM and NZ Protective Security Requirements | NZ Government (GCSB / NZSIS) | Crown copyright, CC BY 4.0 | IDs and paraphrases, attributed. |
| ASD Essential Eight | Australian Signals Directorate | CC BY 4.0 | Strategy names and paraphrases, attributed. |
| OWASP Top 10 for LLM Applications 2025, OWASP Agentic AI threats | OWASP Foundation | CC BY-SA 4.0 | IDs and own-words titles; attribution given. |
| Google Secure AI Framework (SAIF) | Google LLC | Publisher terms | Risk IDs and own-words titles. |
| CVSS v3.1 specification | FIRST.org, Inc. | Free use with attribution | The scoring formula is implemented in `tools/axoltek/report/cvss.py`; "CVSS" is used with credit to FIRST. |
| CIS Benchmarks (for example CIS Microsoft Azure Foundations, CIS Microsoft Windows 11 Enterprise, CIS Microsoft Windows Server 2022), Microsoft Security Baselines and the Microsoft Cloud Security Benchmark (MCSB) | Center for Internet Security, Inc.; Microsoft | Publisher terms (CIS Benchmarks: CC BY-NC-SA 4.0, **verify**) | Cited by name, version and recommendation or setting ID only (`tools/axoltek/cloud/normalize.py`, `data/hardening/*.json`, with `refs.verified: false`); no benchmark text. |
| JA4 TLS client fingerprint; JA4H and the wider JA4+ suite | FoxIO, LLC | JA4: BSD-3-Clause. JA4H / JA4+: FoxIO License 1.1 (FoxIO states that some JA4+ methods are patent-pending) | `tools/axoltek/detections/scanner_fingerprint.py` reads JA4 / JA4H values that other tools have already written to the operator's logs, decodes their published field layout and matches them against a watchlist (`data/detections/fingerprints/ja4-watchlist.json`). It computes no fingerprints and copies no FoxIO code. How the FoxIO License applies to this use is under review. |
| Sigma rule format | SigmaHQ | Format specification (LGPL/DRL apply to SigmaHQ code and rules, which Axoltek does **not** copy) | Axoltek writes its own rules in the Sigma format. |
| Contributor Covenant 2.1 | Contributor Covenant | CC BY 4.0 | Adapted for `CODE_OF_CONDUCT.md`, with attribution. |

## 6. Fonts, model weights and device firmware

**Fonts.** Axoltek does not bundle or download web fonts. The GUI and reports use the
operator's system font stack. A few stylesheets name families such as JetBrains Mono, Plus
Jakarta Sans or Space Grotesk as an optional preference; they are used only if the font is
already installed. No font licence obligations attach to this repository.

**LLM weights.** No model weights are bundled. Operators pull them locally (for example with
Ollama) under each model's own licence. A hosted or commercial deployment that runs those models
must follow each model licence (for example the Llama Community Licence attribution and
acceptable-use policy). The setup wizard shows each recommended model's licence and a one-line
note on business use; the licence labels are a self-assessed reading of each maker's published
terms, not legal advice.

**Device firmware.** The Axoltek handheld device firmware is proprietary, is **not** in this
repository, is unpublished and is not licensed under the Apache License 2.0. The notices for the
firmware's own third-party components ship with the device, not with this repository. See
[`docs/LEGAL.md`](docs/LEGAL.md) section 9.

## 7. Third-party trademarks

All product names, logos and brands named in this repository are the property of their
owners. Names are used only to identify the tool, service or standard being referred to
(nominative use). Axoltek is **not affiliated with, sponsored by or endorsed by** any of them,
including Google, Mandiant, Microsoft, Amazon Web Services, Anthropic, OpenAI, Meta, Ollama,
CrowdStrike, Splunk, Tenable, Qualys, Rapid7, Netwrix, Hak5 (owner of the DuckyScript and
related marks), LilyGO, Espressif, The MITRE Corporation, the Center for Internet Security,
ISO, IEC, AICPA, PCI Security Standards Council (owner of the PCI DSS mark), NIST, OWASP,
FIRST, CISA, Canonical (Ubuntu), Red Hat, Software in the Public Interest (Debian), SUSE (SUSE, openSUSE),
Alpine Linux, Google (OSV.dev)
or any government agency. "SOC 2", "PCI DSS" and "ISO" are used nominatively only, with no logos. Fortune 500 is a
registered trademark of Fortune Media. See [`TRADEMARKS.md`](TRADEMARKS.md).

## 8. Required attribution strings (verbatim)

The strings below are generated from, and must stay byte-for-byte equal to, `DATA_ATTRIBUTIONS` in
[`tools/axoltek/legal.py`](tools/axoltek/legal.py) (enforced by `tools/axoltek/tests/test_legal_constants.py`).
They are never translated. Each is on one line so the comparison is exact.

**Data sources** (each report footer shows only the sources that report used, from
`model["data_sources_used"]`; the NVD, FIRST EPSS and MITRE ATT&CK strings are always shown):

- **NVD:** "This product uses data from the NVD API but is not endorsed or certified by the NVD."
- **CISA KEV:** "Source: CISA Known Exploited Vulnerabilities Catalog. Use does not imply endorsement by CISA."
- **FIRST EPSS:** "See EPSS at https://www.first.org/epss"
- **MITRE ATT&CK:** "(c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK(R) is a registered trademark of The MITRE Corporation."
- **Microsoft MSRC:** "Source: Microsoft Security Response Center Security Update Guide. No endorsement by Microsoft."
- **OSV.dev:** "Vulnerability data from OSV.dev and its contributing databases; see each record's source and licence."
- **OSV.dev contributing sources:** "OSV.dev contributing databases keep their own licences, for example: GitHub Advisory Database, PyPI Advisory Database and Go Vulnerability Database (CC BY 4.0), RustSec (CC0 1.0), AlmaLinux (MIT), Rocky Linux (BSD), Alpine SecDB and Ubuntu (CC BY-SA 4.0)."
- **Red Hat:** "Contains Red Hat security data (c) Red Hat, Inc., CC BY 4.0 (https://access.redhat.com/security/data); changes: normalised/filtered."
- **Ubuntu (Canonical):** "Contains Ubuntu security data (c) Canonical Ltd., listed by OSV.dev as CC BY-SA 4.0 (terms to be verified). Ubuntu is a registered trademark of Canonical Ltd."
- **Debian:** "Contains data from the Debian Security Tracker (https://security-tracker.debian.org), credited to the Debian Security Team (terms to be verified). Debian is a registered trademark of Software in the Public Interest, Inc."
- **Alpine Linux:** "Contains Alpine Linux security data (Alpine SecDB, https://secdb.alpinelinux.org), listed by OSV.dev as CC BY-SA 4.0 (terms to be verified)."
- **SUSE / openSUSE:** "Contains SUSE and openSUSE security data published by SUSE via OSV.dev (terms to be verified). SUSE and openSUSE are trademarks of SUSE LLC."
- **endoflife.date:** "Lifecycle data from endoflife.date (MIT)."

**Other notices** (shown where the data is used, or listed here where display is not practical):

- **DB-IP:** "Geographical data courtesy of DB-IP (https://db-ip.com) under CC-BY 4.0 license."
- **MITRE ATLAS:** "MITRE ATLAS(TM), (c) The MITRE Corporation."
- **CIS Controls:** "CIS Controls(R) v8, (c) Center for Internet Security, Inc. Control numbers are referenced for interoperability only; titles are Axoltek's own short paraphrases and no CIS text or safeguard wording is reproduced. CIS Controls is a registered trademark of CIS."
- **OWASP:** "OWASP Top 10 for LLM Applications 2025, OWASP Foundation, CC BY-SA 4.0 (https://genai.owasp.org/llm-top-10/). IDs referenced; titles paraphrased."
- **NZ Government:** "Contains information from the NZ Information Security Manual and the Protective Security Requirements, Crown copyright, licensed under CC BY 4.0."
- **ASD:** "Essential Eight (c) Commonwealth of Australia (Australian Signals Directorate), CC BY 4.0."
- **Natural Earth (courtesy):** "Made with Natural Earth."

DB-IP longer form, for documents with room for it: This product includes GeoIP data created by DB-IP,
available from https://db-ip.com under the Creative Commons Attribution 4.0 International License.
MITRE ATT&CK terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ .
MITRE ATLAS: https://atlas.mitre.org/ . The CIS string is the short form of the `attribution` field of
`data/controls/cis-v8.json`.

**Framework catalogues** (each equals the `attribution` field of its `data/controls/` catalogue and is
shown with that framework's gap view):

- **PCI DSS (PCI SSC):** "PCI DSS is a standard of PCI Security Standards Council, LLC. Requirement numbers are referenced for interoperability; titles are Axoltek's own paraphrases. No endorsement by PCI Security Standards Council is implied."
- **AICPA Trust Services Criteria (SOC 2):** "2017 Trust Services Criteria (revised points of focus 2022) (c) AICPA. Criterion IDs are referenced for interoperability; titles are Axoltek's own paraphrases. SOC 2 is an AICPA attestation framework; no endorsement is implied."
- **ISO/IEC 27001:** "ISO/IEC 27001:2022 and ISO/IEC 27001:2022/Amd 1:2024 (c) ISO and IEC, all rights reserved. Annex A control and clause numbers are referenced for interoperability only; titles are Axoltek's own paraphrases and no ISO text is reproduced. No ISO or IEC endorsement is implied. Obtain the standards from ISO or your national standards body."
- **NZ Privacy Act 2020:** "Privacy Act 2020 (New Zealand), Crown copyright, reusable New Zealand legislation (legislation.govt.nz). Principle and section numbers referenced; titles are Axoltek's own paraphrases. No endorsement by the New Zealand Government or the Privacy Commissioner is implied. Not a legal interpretation."
- **Mexico LFPDPPP 2025:** "Ley Federal de Protección de Datos Personales en Posesión de los Particulares, cited as LFPDPPP (DOF 2025-03-20); official text published by the Cámara de Diputados. Principle-based ids and titles are Axoltek's own English paraphrases. No endorsement by any Mexican authority is implied. Not a legal interpretation."

Where they are shown: every report footer (`tools/axoltek/report/templates/_legal_footer.*.j2`)
shows the data-source strings of the sources that report used; every generated map shows the DB-IP
string (`tools/axoltek/report/map.py`); gap views show their framework string; the GUI About / Legal
panel names the third-party data and links to this file. Strings marked "terms to be verified" follow
sources whose terms the maintainers have not yet confirmed.

## 9. Full licence texts

### 9.1 MIT licence (Feather icons)

```
The MIT License (MIT)

Copyright (c) 2013-2017 Cole Bemis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 9.2 Creative Commons Attribution 4.0 (DB-IP, NZ Government, ASD)

Licence: https://creativecommons.org/licenses/by/4.0/legalcode

### 9.3 Other licences

The texts of PSF-2.0, BSD-3-Clause, Apache-2.0, MIT (for the Python packages) and the
CPython bundled-component licences ship inside each wheel and inside the CPython
distribution. The installer build copies them into `LICENSES/third-party/`
(`tools/packaging/collect_licenses.py`). The repository's own `LICENSES/` folder holds the SPDX
texts that `REUSE.toml` and the file headers use (`Apache-2.0`, MIT, CC-BY-4.0,
CC0-1.0, `LicenseRef-FIRST-EPSS` and
`LicenseRef-Vendor-Published-Data`, `LicenseRef-Axoltek-Brand-Assets`). SPDX texts:
https://spdx.org/licenses/

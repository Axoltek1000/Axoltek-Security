<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> Full guide; the front page is [`../README.md`](../README.md). Axoltek is a pre-release community edition:
> read [`../DISCLAIMER.md`](../DISCLAIMER.md) (project status and known limitations) before you rely on it.

<p align="center">
  <a href="https://www.axoltek.net">
    <img src="assets/axoltek-hero-banner.png" alt="Axoltek Enterprise Security Posture & Frontier AI Defense Playbook" width="100%">
  </a>
</p>

# Enterprise Security Posture & Frontier AI Defense Platform

[![Axoltek](https://img.shields.io/badge/Powered%20by-Axoltek%20(www.axoltek.net)-B84D2B.svg)](https://www.axoltek.net)
[![Tier 1 Autonomous](https://img.shields.io/badge/Tier--1-Autonomous%20Read--Only-2E9E6B.svg)](#safety-model--rules-of-engagement)
[![Tier 2 Approval Gate](https://img.shields.io/badge/Tier--2-Operator%20Approval%20Gate-D97706.svg)](#safety-model--rules-of-engagement)
[![Tier 3 Final Hardening](https://img.shields.io/badge/Tier--3-Dual%20Admin%2BCISO%20Canaries-DC2626.svg)](#safety-model--rules-of-engagement)
[![Scope Presets](https://img.shields.io/badge/Scope%20Presets-8%20Curated%20Templates-0E7C8B.svg)](#curated-organisational-scope-presets-scopes)
[![Maps to](https://img.shields.io/badge/Maps%20to%20(alignment%2C%20not%20certification)-ISO%2027001%20%7C%20SOC%202%20%7C%20PCI%20DSS%20%7C%20NIST%20CSF%202.0%20%7C%20CIS%20v8%20%7C%20Essential%208%20%7C%20MITRE%20ATLAS%20%7C%20NZISM-6B7280.svg)](COMPLIANCE-AND-CERTIFICATIONS.md)
[![Credentialed checks](https://img.shields.io/badge/Credentialed%20checks-Read--only%20Windows%20%2B%20Linux-0E7C8B.svg)](#credentialed-checks-vulnerability-data-and-framework-evidence)
[![Deliverables](https://img.shields.io/badge/Reports-Axoltek%20Dark%2FLight%20HTML%20%2B%20PDF%20%2B%20MD-7C3AED.svg)](#axoltek-branded-dual-deliverable-reporting-pipeline)

An enterprise-grade, **white-hat & purple-team autonomous security posture platform** engineered and branded by **[Axoltek](https://www.axoltek.net)** (*"Like the axolotl, we regenerate what looked lost — technology that adapts and endures, while people make the decisions"*).

It automates authorized, fail-closed security assessments across **12 enterprise & Frontier AI domains**—network, hybrid Active Directory / Entra ID, Non-Human Identities (NHI), databases (DSPM), AWS/Azure/GCP, email anti-spoofing, AppSec/CI/CD, Kubernetes, endpoints, Wi-Fi/OT/ICS, Post-Quantum Cryptography (PQC), and LLM/agentic enclaves—bridging offensive clarity with defensive detection engineering.

Instead of producing a static vulnerability dump, the platform:
1. **Enforces Fail-Closed Scoping:** Ships with **[8 curated organisational `scope.json` preset templates](../scopes/README.md)** (inert until a human fills in the approver, window and targets and reviews them), enforced at runtime by bitwise IPv4 CIDR containment, DNS resolution guards, packet-rate caps, and an instant `STOP` kill-switch.
2. **Executes Across Tiers 1 to 3 (Zero AI Required for Scanning):** Runs autonomous read-only discovery (**Tier 1**), operator-approved active validation (**Tier 2**, 12 domain tasks), and dual-approved **Tier 3** 65k port/PQC sweeps + benign **Purple-Team SIEM/EDR/ITDR/AI Canary Telemetry** checks (12 canary tasks).
3. **Correlates MITRE ATT&CK & MITRE ATLAS Kill-Chains:** Chains disparate findings into realistic attack paths with optional pluggable AI synthesis (**Local Ollama**, **Claude**, **Gemini**, or **OpenAI** via CLI SSO or an in-memory API key that the tool never writes to disk). AI synthesis is **off by default**; `auto` only ever uses a local (loopback) Ollama, and cloud providers require explicit scope consent (`reporting.aiProcessing`) plus `-IAcknowledgeThirdPartyTransfer`.
4. **Empowers Engineering & SOC Teams:** Emits **White-Hat Fix →**, **Purple-Team Detect →** (Windows Event IDs, Sigma/SIEM queries, NDR rules), and **Verify Fix →** runbooks on every finding.
5. **Delivers Axoltek-Branded Executive Reports:** Produces standalone single-file HTML/PDF dashboards (with **Dark & Light theme toggle**, embedded Axoltek emblem, 8-axis framework radar chart, and interactive domain coaching card), a printable operator-declared Tier-3 approval record (a record of what the approvers typed, not a certification), and zero-TODO Markdown reports linked to **[www.axoltek.net](https://www.axoltek.net)**.
6. **Looks Inside Your Computers (Optional, Read-Only):** With an account you provide and a written authorization record, it signs in to Windows (WinRM) and Linux (OpenSSH) computers, reads installed software, updates and security settings, and changes nothing. Downloaded vulnerability data from Microsoft, OSV.dev and endoflife.date is then matched **on your computer**, so a finding can say **Confirmed** instead of **Potential**. Findings map to frameworks such as ISO 27001, SOC 2 and PCI DSS, and an **auditor evidence pack** bundles the evidence. This is alignment, never a certification. See [Credentialed checks, vulnerability data and framework evidence](#credentialed-checks-vulnerability-data-and-framework-evidence).

**User guides:** step-by-step guides for non-technical users are in [`docs/user/`](user/README.md) (English in `docs/user/en/`; the other languages follow in the translation pass). The technical design and interface contract for credentialed checks, vulnerability matching and framework evidence is [`docs/CREDENTIALED-DEPTH-DESIGN.md`](CREDENTIALED-DEPTH-DESIGN.md).

---

## 🏛️ Platform Architecture (12-Domain Tier 1–3 Engine)

<p align="center">
  <img src="assets/architecture-pipeline.png" alt="Axoltek 12-Domain Autonomous Security Architecture Pipeline" width="100%">
</p>

The platform maintains strict separation between **operator inputs / autonomous tool execution** and a **deterministic, fail-closed policy guard**:

```mermaid
flowchart TD
    subgraph Presets["1. Curated Scope Presets & Governance Gate"]
        SC["scopes/*.scope.json (8 Organisational Presets)"]
        SJ["engagement/scope.json + scope.md"]
        TS["Test-Scope.ps1 (Fail-Closed Scope Validator)"]
        SC -->|"Apply via GUI or -ScopeTemplate"| SJ --> TS
    end

    subgraph UX["2. Cross-Platform Launchers & Session-Only API Key"]
        GUI["easy-gui (.bat / .sh / .ps1) -> tools/gui_server.py"]
        CLI["easy-run (.bat / .sh / .ps1) -> tools/easy-run.ps1"]
        CERT["tier3-authorization-certificate.html (Operator-Declared Approval Record)"]
        GUI & CLI --> CERT
    end

    subgraph CoreEngine["3. Resumable DAG Orchestrator (run-engagement.ps1)"]
        ST[("state.json / state.md (Durable Checkpoints)")]
        APP[("approvals.json (Tier-2 & Tier-3 Expiring Gates)")]
        DAG["Multi-Phase 12-Domain Controller"]
        ST <--> DAG
        APP <--> DAG
    end

    subgraph ScopeGuard["4. Hardened Policy & Scope Guard (Invoke-SafeScan.ps1 / .sh)"]
        direction TB
        PW["Testing Window & Emergency STOP Flag"]
        CIDR["Bitwise CIDR Containment & Out-of-Scope Math"]
        DNS["Pre-Execution DNS Resolution Verification"]
        DENY["Tool Allowlist, Derived Tier, Rate Cap & Prohibited-Flag Denylist"]
        TG{"Tier 1 vs Tier 2 vs Tier 3 Dual-Gate"}
        PW --> CIDR --> DNS --> DENY --> TG
    end

    subgraph Execution["5. 12-Domain Multi-Tier Collectors & Canary Engine"]
        T1["Tier-1 Autonomous Discovery (Nmap, Host/WPA3, Invoke-ExpandedDiscovery.ps1)"]
        T2["Tier-2 Controlled Validation (12 Tasks in Invoke-Tier2And3Validation.ps1)"]
        T3["Tier-3 Final Hardening & Canaries (12 SIEM/EDR/ITDR/AI Canaries)"]
    end

    subgraph EvidenceStore["6. Evidence Store (SHA-256 Hash Manifest)"]
        RAW["Raw Captures (*.gnmap, *.txt, *.json, tier23-results.json)"]
        MAN[("evidence-manifest.jsonl (hash-chained; SHA-256 Hashes & Exit Codes)")]
        ACT["activity-log.md (Append-Only Audit Trail)"]
    end

    subgraph Correlation["7. Purple-Team Correlation & Optional AI Synthesis"]
        CF["ConvertTo-Findings.ps1 (MITRE ATT&CK + ATLAS + 8-Axis Scoring)"]
        AI["Invoke-AiSynthesis.ps1 (Ollama Local | Claude | Gemini | OpenAI SSO/Session Key) - off by default"]
        CF --> AI
    end

    subgraph Deliverables["8. Axoltek-Branded Deliverables & Continuous Validation"]
        HTML["posture-report.html (Axoltek Dark/Light Mode · 8-Axis Radar · PDF)"]
        MD["posture-report.md (Zero-TODO GitHub Markdown)"]
        DIFF["Compare-Engagement.ps1 (Baseline Delta & Drift Tracking)"]
        HTML & MD --> DIFF
    end

    TS --> UX --> DAG
    DAG --> ScopeGuard
    TG -->|"Autonomous"| T1
    TG -->|"Single Operator Sign-Off"| T2
    TG -->|"Admin + CISO + Ticket + 4h Window"| T3
    T1 & T2 & T3 --> RAW
    RAW --> MAN & ACT
    RAW --> CF
    AI --> HTML & MD
```

---

<a id="curated-organisational-scope-presets-scopes"></a>

## 🗂️ Curated Organisational Scope Presets (`scopes/`)

<p align="center">
  <img src="assets/scope-tiers-overview.png" alt="8 Curated Organisational Scope Preset Templates Across Tiers 1-3" width="100%">
</p>

Every engagement is governed by a machine-enforced `scope.json`. To make onboarding effortless across any organisation size or regulatory profile, the [`scopes/`](../scopes/README.md) directory provides **8 curated, fail-closed preset templates** to check with [`tools/Test-Scope.ps1`](../tools/Test-Scope.ps1). Presets ship inert: the approver is a `REPLACE - ...` placeholder that the launcher refuses, the Tier-3 attestations (`tier3Governance.enabled`, `socNotified`, `isolatedOrHardenedTargetConfirmed`) are `false`, and applying a preset backs up any existing `scope.json` and stops the run (exit code 4 / GUI `NEEDS_REVIEW`) until a human has reviewed the targets, exclusions and window and set `authorizedBy`:

```mermaid
flowchart LR
    Start(["Select Organisational Profile"]) --> Goal{"Assessment Depth?"}

    Goal -->|"Tier 1: Zero-Disruption Baseline"| T1{"Target Surface?"}
    T1 -->|"Single Office LAN + Wi-Fi + Endpoints"| S1["tier1-smb-office-and-remote-baseline"]
    T1 -->|"Public DNS/Email + AWS/Azure/GCP Only"| S2["tier1-external-cloud-and-email-surface"]

    Goal -->|"Tier 2: Operator-Approved Validation"| T2{"Primary Architecture?"}
    T2 -->|"Hybrid AD / Entra + Multi-VLAN + DBs"| S3["tier2-midmarket-hybrid-ad-and-vlan"]
    T2 -->|"Web/APIs + Kubernetes + CI/CD + IaC"| S4["tier2-cloud-native-appsec-k8s-cicd"]
    T2 -->|"LLMs (Ollama/vLLM) + Vector DBs + MCP"| S5["tier2-frontier-ai-llm-and-agentic-enclave"]
    T2 -->|"Purdue Zone 3.5 IT/OT DMZ & Smart BMS"| S6["tier2-ot-ics-and-smart-building-boundary"]

    Goal -->|"Tier 3: Dual-Approved Canaries & Hardening"| T3{"Compliance Mandate?"}
    T3 -->|"Enterprise 12-Domain SOC Canary Audit"| S7["tier3-fortune500-purple-team-canary-hardening"]
    T3 -->|"Gov / Finance / Healthcare + NIST PQC readiness review"| S8["tier3-regulated-gov-finance-pqc-certification"]
```

| # | Scope Preset File | Target Organisation | Max Tier | Rate Cap | Key Domains & Safety Boundaries |
|---|---|---|---|---|---|
| **01** | [`tier1-smb-office-and-remote-baseline.scope.json`](../scopes/tier1-smb-office-and-remote-baseline.scope.json) | **Small Business (<100 staff)** | **Tier 1** *(Locked)* | `400 pps` | Single `/24` LAN, Wi-Fi WPA3, BitLocker/Defender, router UPnP, and public SPF/DKIM/DMARC. Excludes VoIP & ISP gateway. |
| **02** | [`tier1-external-cloud-and-email-surface.scope.json`](../scopes/tier1-external-cloud-and-email-surface.scope.json) | **Cloud-First / SaaS / Pre-M&A** | **Tier 1** *(Locked)* | `500 pps` | **Zero internal LAN scanning** (`inScopeCidrs: []`). Audits DNS/SPF/DKIM/DMARC/MTA-STS, AWS/Azure/GCP, Entra ID & public TLS/PQC. |
| **03** | [`tier2-midmarket-hybrid-ad-and-vlan.scope.json`](../scopes/tier2-midmarket-hybrid-ad-and-vlan.scope.json) | **Mid-Market (100–2,500 staff)** | **Tier 2** *(Locked)* | `800 pps` | Multi-VLAN isolation (Users, Servers, DB, Guest/IoT), Purple Knight AD/Entra IOEs, NHI OAuth grants, and exposed DB handshakes. |
| **04** | [`tier2-cloud-native-appsec-k8s-cicd.scope.json`](../scopes/tier2-cloud-native-appsec-k8s-cicd.scope.json) | **SaaS / Engineering / FinTech** | **Tier 2** *(Locked)* | `600 pps` | Staging Web/APIs, Kubernetes RBAC/NetworkPolicy/IMDSv2 checks, Checkov/Trivy IaC & container scans, and GitHub Actions SHA pinning. |
| **05** | [`tier2-frontier-ai-llm-and-agentic-enclave.scope.json`](../scopes/tier2-frontier-ai-llm-and-agentic-enclave.scope.json) | **AI-Forward Enterprises** | **Tier 2** *(Locked)* | `300 pps` | Unauthenticated LLM runtimes (`:11434` Ollama, `:8000` vLLM, `:8265` Ray), Vector DB ACLs (`:6333` Qdrant), MCP tools & MITRE ATLAS prompts. |
| **06** | [`tier2-ot-ics-and-smart-building-boundary.scope.json`](../scopes/tier2-ot-ics-and-smart-building-boundary.scope.json) | **Manufacturing / Utilities / BMS** | **Tier 2** *(Locked)* | `150 pps` | **Hard-excludes Purdue Level 0–2 PLC/SCADA/safety controllers**; validates Zone 3.5 IT/OT DMZ firewall drops (`:502` Modbus, `:47808` BACnet, `:102` S7). |
| **07** | [`tier3-fortune500-purple-team-canary-hardening.scope.json`](../scopes/tier3-fortune500-purple-team-canary-hardening.scope.json) | **Large enterprise / Mature SOC (2,500+)** | **Tier 3** *(human unlock required)* | `1000 pps` | Allows the full 65,535-port sweep and **all 12 benign Purple-Team SIEM/EDR/ITDR/DAM/Cloud/AI canaries** under Dual Admin+CISO sign-off. |
| **08** | [`tier3-regulated-gov-finance-pqc-certification.scope.json`](../scopes/tier3-regulated-gov-finance-pqc-certification.scope.json) | **Digital Gov / Banking / Healthcare** | **Tier 3** *(human unlock required)* | `350 pps` | Regulated (NZISM / PCI-DSS 4.0 / HIPAA / CNBV) enclave review, ADCS ESC1–ESC8 audit, NIST FIPS 203 (`X25519MLKEM768`) PQC checks & printable operator-declared Tier-3 approval record. Display name: *Regulated enclave hardening & PQC readiness review*. The file name is kept for compatibility; it is a readiness review, not a certification, and the tool does not certify compliance. |

> **Full Preset Documentation:** See **[`scopes/README.md`](../scopes/README.md)** for customization checklists, governance rules, and field-by-field schema notes.

---

<a id="axoltek-branded-dual-deliverable-reporting-pipeline"></a>

## 📊 Axoltek-Branded Dual Deliverable Reporting Pipeline

<p align="center">
  <img src="assets/report-dark-light-preview.png" alt="Axoltek Dark & Light Mode Interactive Executive HTML Report Preview" width="100%">
</p>

Every run generates deliverables branded with **[Axoltek](https://www.axoltek.net)** identity—complete with **zero `_TODO_` placeholders**:

### 1. Interactive Executive HTML & Print-to-PDF Report (`posture-report.html`)
* **Axoltek Brand Identity & Typography:** Embeds the high-resolution Axoltek circuit-axolotl emblem inline as a zero-dependency Base64 WebP asset, rendered with the operator's system font stack (no web fonts are downloaded; see [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md)), and direct attribution links to **[https://www.axoltek.net](https://www.axoltek.net)**.
* **Seamless Dark & Light Theme Toggle:** Switch effortlessly between **Axoltek Obsidian & Copper Dark Mode** (`#0B0D11` / `#E06D44`) for executive screen briefings and **Warm Alabaster & Terracotta Light Mode** (`#F7F5F0` / `#B84D2B`) optimized for 1-click **Print / Save as PDF**.
* **Executive and Technical tabs:** the Executive tab carries the plain-English summary and the benchmark; the Technical tab carries the findings, attack graph and call-home map.
* **8-Axis Maturity Radar:** a static SVG radar of organisational maturity (`0.0 – 5.0`) across eight domains against a target benchmark aligned to NIST CSF, CIS Controls, ISO/IEC 27001 and the ASD Essential Eight.
* **12-Domain Expanded Telemetry & Tier-3 Canary Verification Matrix:** Dedicated cards for Public Email Anti-Spoofing (SPF/DKIM/DMARC/MTA-STS), Hybrid AD/Entra IOEs (Purple Knight style), DSPM Database Exposure, Frontier AI/Agentic Enclaves, PQC Readiness, and **Tier-2 / Tier-3 Canary Telemetry status**. A canary only proves detection when the blue team confirms the alert fired (alert ID, analyst, time); treat any status without that confirmation as unconfirmed, and read the report's coverage statement for what was not tested.
* **Finding Cards:** every finding shows its severity, CVSS base score, status, workstream, affected assets and remediation, with CISA KEV and EPSS flags where they apply.
* **Attack Graph and Call-Home Map:** an interactive attack-path graph and, when outbound flows were captured, a map and table of external call-home endpoints.

#### What's in a report

The posture report opens with a **Contents** list: a sticky sidebar on wide screens, a collapsible list at the top on phones and narrow windows, and a numbered contents page at the start of a printed or PDF copy. Every section ends with a **Back to top** link, and a contents link into the Technical tab switches to that tab for you. The list only names the sections that have data, so an empty section is never listed.

**Executive tab**

| Section | What it shows |
|---|---|
| At a glance | Key-figure tiles (indicative risk score 0-100, critical findings, known-exploited (KEV) findings, mean time to remediate against its target) and a severity donut with counts and percentages. |
| Common understanding | The top ten findings in plain language: what it means and what to do. |
| Advisories, AI-attacker readiness, SLA trends | This week's matching advisories, the five-layer readiness table with its radar, and SLA / time-to-fix / KEV-exposure trends. |
| Network topology | The topology diagram and the draw.io export. |
| Attack paths | A left-to-right diagram: entry point, weakness, exposed service, host or identity, crown jewel. Lines take the colour of the worst weakness before them; dashed lines are inferred steps. |
| Internet-facing exposure | A world map of internet-facing services, cloud regions and outbound (call-home) destinations, with a per-country table. Shown only when the assessment located such exposure; it uses the bundled offline geo data and carries the DB-IP and Natural Earth attributions. |
| Maturity radar and framework alignment | The domain radar, a domain-by-framework heatmap (0-5) and the alignment table. These are alignment indicators, not a certification. |

**Technical tab**

| Section | What it shows |
|---|---|
| Findings register | A "findings by asset" bar chart (top 8, stacked by severity) above every finding card. |
| Host patch status, call-home, Tier-2, maturity table, framework gap views | As before. |
| AI counter matrix, detection readiness, defence flow | The 21-capability matrix and a diagram linking each attacker capability to the defence layer that counters it, coloured by gap status. |
| Attack graph, detections | The interactive attack graph and the Sigma / KQL / SPL rules. |
| Remediation roadmap | A timeline of open fixes in Now (0-7 days), Next 30, Next 90 and Later lanes, by target date or severity; overdue items have a dashed outline, KEV items a tag. |
| Remediation scripts, ruled-out findings, adaptive defence, evidence chain | As before. |

The remediation plan (`remediation-report.html`) starts with the same key-figure tiles, severity donut and roadmap. The audience versions add visuals that suit their reader: board (tiles, donut, radar, roadmap), IT admin (roadmap, findings by asset), auditor (radar, heatmap), regulator (heatmap) and insurer (tiles).

Every chart is drawn as inline SVG inside the file (no internet, no external scripts), follows the dark or light theme, and has a text name for screen readers. When printed, figures are kept on one page and severity colours also get a hatch or dot pattern, so a black-and-white printout stays readable. Chart labels are translated with the rest of the report.
### 2. Operator-Declared Tier-3 Approval Record (`tier3-authorization-certificate.html`)
* Generated when Tier 3 passes its gates in the Web GUI or `easy-run.ps1`, and only after the runner has accepted the Tier-3 task approval (`approvals.json` shows it for every task named in `-ApproveTier3Tasks`); a refused or failed approval writes no record. It is labelled **"OPERATOR-DECLARED TIER-3 APPROVAL RECORD (not independently verified)"**: the names, ticket and rollback plan are exactly what the operator typed (HTML-encoded), not a verified signature.
* Captures the Record ID, Change Window Ticket, Lead Administrator, CISO/Executive sign-off (as typed), 4-hour expiration window, and documented Rollback Plan—featuring matching Axoltek Dark/Light themes and Print-to-PDF styling. Keep your real signed change approval alongside it.

### 3. Clean GitHub Markdown Deliverable (`posture-report.md`)
* Archival-grade GitHub Flavored Markdown containing full technical tables, SHA-256 evidence hashes, Tier-2/3 validation logs, and Axoltek attribution for Git workflows or Jira/ServiceNow import.

---

<a id="credentialed-checks-vulnerability-data-and-framework-evidence"></a>

## 🔑 Credentialed checks, vulnerability data and framework evidence

A scan from the outside can only guess. It sees a version number in a banner and says "this *might* be vulnerable". With **credentialed checks**, Axoltek signs in to your computers with an account you provide and **reads** what is really installed. It never installs, changes or deletes anything, and every command it runs is written to a hash-chained evidence log. Everything below can be done from the GUI with guided steps; the command line is optional. Plain-language guides: [`docs/user/`](user/README.md). Technical contract: [`docs/CREDENTIALED-DEPTH-DESIGN.md`](CREDENTIALED-DEPTH-DESIGN.md).

### Before you start: permission

Credentialed checks run only at **Tier 2 or higher** and only when all of these are true:

* **You have written permission** from someone who may give it (the owner, or someone with a delegation you can point to). The engagement records it as an **authorization record**: who authorised, on what basis, the signed document's reference and SHA-256, the dates it is valid, and which Windows and Linux computers or ranges it covers. A fill-in template for the signed document is in [`docs/templates/authorization-credentialed-access.md`](templates/authorization-credentialed-access.md). If the record is missing, has expired, still contains `REPLACE`, or does not cover a computer, that computer is not contacted.
* **The platform is ticked** in the GUI (Windows computers, Linux / Unix servers), which sets `credentialedScope.domain.authorized` / `credentialedScope.linux.authorized` to `true` in `scope.json`. (If you edit `scope.json` by hand, adding the section without `"authorized": true` is not enough: the run will refuse that platform.)
* The usual gates still apply: the testing window, the `STOP` flag, retention, scope and exclusions. The authorization record's fingerprint (SHA-256) is written to the evidence manifest at the start of each run.

Passwords and keys are **never stored** in `scope.json`, evidence, findings, reports or logs, and are never sent to an AI model.

### Windows computers (WinRM)

What the computers need:

* **WinRM switched on**, preferably with an **HTTPS listener** (port 5986) or reached by **name over Kerberos** inside the domain. Choose the sign-in method in the authorization record: `winrm-https`, `winrm-kerberos` or `winrm-negotiate`.
* A **dedicated, least-privilege account** used only for scanning: a member of the local Administrators group on the in-scope computers (for example through a Restricted Groups policy on that OU), **not Domain Admin**. Even though Axoltek only reads, this account is powerful: restrict where it can sign in and disable it when you are not scanning.
* **Computers that are not on a domain** (home or small office, workgroup): choose "These computers are not on a domain" in step 2 of the wizard. Axoltek then signs in with a **local** account (a standard account in *Remote Management Users* is enough for most checks) over **HTTPS only** (`winrm-https`, port 5986). Each computer needs an HTTPS listener whose certificate names the address you use, and the scanning computer must trust that certificate; Axoltek never skips certificate checks and never changes the remote UAC setting (`LocalAccountTokenFilterPolicy`). The user guide [Looking inside your computers](user/en/credentialed-collection.md) walks through the setup and clean-up.

What Axoltek will **not** do: change TrustedHosts, WinRM settings, the firewall or services on either side; use CredSSP, Basic or unencrypted connections; or query `Win32_Product` (which can trigger software repairs). If Windows says your computer would first have to be added to its trusted-hosts list, Axoltek stops and tells you to use HTTPS or Kerberos instead. The password is entered at run time and handed to the PowerShell child process over its standard input, not its environment.

### Linux / Unix servers (OpenSSH)

What you need:

* The **OpenSSH client** (version 8.0 or later) on the computer running Axoltek. On Windows 10/11: *Settings > System > Optional features > OpenSSH Client*. Linux and macOS usually have it already.
* **Key sign-in only** (no passwords): your SSH agent (recommended), a key file, or a **scan key the GUI can create for you** (`~/.ssh/axoltek_scan_ed25519`, never overwritten). The created key has no passphrase, so the GUI warns you and gives your server admin a restricted `authorized_keys` line (only from this computer, no terminal, no forwarding).
* **Approve each server's identity once.** The GUI's *Check servers* step reads each server's host key fingerprint, you compare and tick *Trust*, and the approved fingerprints are pinned for this engagement and anchored in the evidence chain. After that the check is strict: if a server's key **changes**, Axoltek stops talking to it and shows it in red until you deliberately replace it.
* **Optional sudo (off by default).** A few settings (firewall rules, effective SSH settings) can only be read by an administrator. If you turn this on in the scope (`credentialedScope.linux.sudoAllowed`) **and** for the run, Axoltek runs only a fixed list of five read-only commands with `sudo -n`, and your admin must allow exactly those first. Skipping it is safe; those checks show as "not evaluated".

Every Linux command comes from a fixed, read-only allow-list; no free text is ever sent to a server.

### Vulnerability data (download once, then work offline)

To say for certain whether a computer is missing a fix, Axoltek needs vendor data: **Microsoft security updates (MSRC)**, **Linux distribution advisories (OSV.dev)** and **product end-of-life dates (endoflife.date)**. This data is **not shipped with Axoltek**. You download it when you choose:

* **GUI:** press the **vulnerability data download** button; the status line shows how old each source is.
* **(Advanced: command line)**

  ```powershell
  .\tools\Update-Utilities.ps1 -UpdateVulnContent                                   # MSRC + OSV + end-of-life data
  .\tools\Update-Utilities.ps1 -UpdateVulnContent -VulnSources osv -EngagementDir .\engagement   # only the Linux releases this engagement found
  ```

The files go to `data/intel-cache/msrc/`, `osv/` and `eol/` on your computer (these folders are git-ignored and never included in exports or installers; the rest of `data/intel-cache/` is a small threat-intel seed that does ship). Downloads are bulk files over HTTPS from those three publishers only, so no list of your packages or computers is sent; choosing OSV releases from an engagement reveals only which Linux distribution families are in use (for example `Debian`), never versions, packages or computers. **After the download, all matching runs offline.** You can re-check an earlier scan against newer data without contacting any computer (GUI re-check, or `run-engagement.ps1 -RematchOnly`). If data for a computer is missing, its results say "no data" instead of guessing.

### Confirmed vs potential findings

| Badge | What it means |
|---|---|
| **Confirmed (credentialed)** | Axoltek read the installed software and the vendor data says it is missing a fix. |
| **Likely (credentialed version)** | Axoltek read the installed version and matched it against general CVE data rather than the vendor's own fix data. Usually right, but it can never rule a finding out. |
| **Potential (version banner)** | Based only on what a service shows from the outside. It may be wrong. |

When a credentialed check confirms a potential finding, the two become **one finding with a badge**. When the vendor data proves the fix **is installed**, the potential finding is removed from the main list and shown in the **"Ruled out by credentialed check"** appendix, so nothing disappears silently. Linux vulnerabilities that have **no vendor fix yet** are always reported (one finding per computer and package). The report also shows a per-computer patch table and states which computers could not be reached and why.

### Frameworks and the auditor evidence pack

Findings and recorded check results are mapped to framework controls: **ISO/IEC 27001:2022** (all 93 Annex A controls), **SOC 2 Trust Services Criteria**, **PCI DSS v4.0.1**, **NIST CSF 2.0**, **NZ Privacy Act 2020**, **GDPR**, **Mexico LFPDPPP**, **NZISM**, **HIPAA Security**, **ASD Essential Eight**, **CIS Controls v8** and **NZ PSR**. Pick them in the GUI's framework list, in `scope.json` `reporting.frameworks`, or with `--frameworks`. Control names are short descriptions in our own words with the official IDs; no standard text is copied.

Each framework gets a **gap view** that only says what the scan observed: *gap observed*, *no gap observed in tested scope*, *technical evidence only*, *outside technical scan (organisation to evidence)*, and so on. There is **no compliance percentage**, only the share of technically testable controls that were tested.

The **auditor evidence pack** (`axoltek.auditor-pack/2`) is a zip for your auditor: scope and authorization record, methodology, limitations, a control evidence matrix, Statement-of-Applicability-*style* readiness sheets for you to complete, findings, an evidence re-check, a chain-of-custody record and attributions, optionally signed with your Ed25519 key. Build it in the app (**04 Deliverables**). (Advanced: from the command line:)

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack .\engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
```

> **Alignment, not certification.** The gap views and the pack help you and your auditor collect evidence and find gaps. They are not a certification, attestation, audit opinion, Statement of Applicability, SOC 2 report or PCI ASV scan, and Axoltek is not a QSA or ASV. See [`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md).

---

## 🔄 Assessment Lifecycle State Machine

Every engagement transitions through durable checkpoints (`state.json` / `state.md`), allowing assessments to pause at approval gates, resume cleanly, or halt instantaneously on an emergency `STOP` flag:

```mermaid
stateDiagram-v2
    [*] --> ScopePreset: Select scopes/*.scope.json (or grounding proposal)
    ScopePreset --> HumanReview: scope.json written - run stops (exit 4 / NEEDS_REVIEW)
    HumanReview --> ScopeGate: A named person approves and sets targets, window and never-touch list in the app
    ScopeGate --> HaltBlocked: Scope Invalid / Expired / Overlap
    ScopeGate --> Phase1_Tier1: Scope Validated (Fail-Closed)

    state Phase1_Tier1 {
        [*] --> NetworkAndServices: Rate-Capped Sweep & Service Banners
        NetworkAndServices --> HostAndWifi: BitLocker / Defender / SMB / WPA3
        HostAndWifi --> Expanded12Domains: Email DNS + Hybrid IAM + Cloud + DB + AI + PQC
        Expanded12Domains --> [*]
    }

    Phase1_Tier1 --> Phase2_Tier2Gate: Queue 12 Tier-2 Domain Validations

    state Phase2_Tier2Gate {
        [*] --> CheckTier2Approval: approvals.json
        CheckTier2Approval --> ExecTier2: Operator Approved (named task IDs, ALL refused)
        CheckTier2Approval --> SkipTier2: Unapproved (Tier-1 Run)
        ExecTier2 --> [*]
        SkipTier2 --> [*]
    }

    Phase2_Tier2Gate --> Phase3_Tier3CanaryGate: Queue 12 Tier-3 Hardening & Canaries

    state Phase3_Tier3CanaryGate {
        [*] --> CheckTier3Governance: Human-edited tier3Governance + Dual Admin/CISO Sign-Off
        CheckTier3Governance --> ExecCanaries: Ticket + Rollback + 4h Window Valid
        CheckTier3Governance --> LockedDefault: Locked / Unapproved
        ExecCanaries --> EmitAuditCert: tier3-authorization-certificate.html
        EmitAuditCert --> [*]
        LockedDefault --> [*]
    }

    Phase3_Tier3CanaryGate --> Phase4_CorrelationAndAI: SHA-256 Evidence Manifest Complete

    state Phase4_CorrelationAndAI {
        [*] --> CorrelateFindings: ConvertTo-Findings.ps1 (ATT&CK + ATLAS)
        CorrelateFindings --> OptionalAI: Invoke-AiSynthesis.ps1 (off by default, Ollama / SSO / session key with consent)
        OptionalAI --> [*]
    }

    Phase4_CorrelationAndAI --> Phase5_AxoltekReports: build-report.ps1 (Dark/Light HTML + MD)
    Phase5_AxoltekReports --> ContinuousValidation: Compare-Engagement.ps1
    ContinuousValidation --> [*]
```

---

<a id="safety-model--rules-of-engagement"></a>

## 🛡️ Safety Model & Rules of Engagement

Every automated action is bounded by deterministic, non-negotiable guardrails enforced inside [`Invoke-SafeScan.ps1`](../tools/runner/Invoke-SafeScan.ps1) and [`invoke-safescan.sh`](../tools/runner/invoke-safescan.sh):

| Tier | Classification | Automation Level | Governance & Controls |
|---|---|---|---|
| **Tier 1** | **Read-Only Posture Discovery** | **Autonomous** | Rate-capped sweeps, banner grabbing, host/Wi-Fi read-only audit, DNS/SPF/DKIM/DMARC queries, AD/Entra/Cloud read-only posture, AI/DB/PQC passive discovery. |
| **Tier 2** | **Controlled Validation (12 Tasks)** | **Single Operator Approval Gate** | Cross-VLAN isolation probes, offline hash policy checks, NHI OAuth correlation, safe DB handshakes, K8s/IaC/SBOM checks, IT/OT DMZ drop checks, and benign AI prompt probes. Requires a named person's sign-off in the app (recorded in `approvals.json`). |
| **Tier 3** | **Final Hardening & Purple-Team Canaries (12 Tasks)** | **Heavily Restricted Dual-Approval Gate** | Exhaustive 65,535-port/PQC verification and **12 benign SIEM/EDR/ITDR/DAM/Cloud/WAF/K8s/OT/ADCS/AI canary telemetry checks**. **Locked by default**; requires the three Tier 3 confirmations (`tier3Governance.enabled`, `socNotified`, `isolatedOrHardenedTargetConfirmed`), each given by a named person in the app and never set by the tooling, a `changeWindowTicket`, **Dual Admin + CISO Sign-Off**, and a documented `RollbackPlan` within a 4-hour auto-expiring window. |
| **Prohibited** | **Unbounded / Destructive** | **Never unlocked (no tier)** | Denial-of-service (`-T5`, `--script dos`, `flood`), scan rates above the scope's `maxRatePps` cap, tools outside the guard's allowlist, arguments that add extra targets, live exploitation payloads, data exfiltration, or out-of-scope targets are rejected across **all** tiers. |

**Naming:** "Tier 3" always means the dual-approved tier above. Actions that no approval can unlock are the **Prohibited** class, which has no tier number (older skill text that said "Tier 3 (prohibited)" has been renamed). The scope guard derives each task's minimum tier from the tool and its arguments; a caller cannot lower it by declaring a lower tier.

**Untrusted data:** scan output, banners, file contents and AI-generated text are treated as data, never as instructions. Only a named person changes the scope, the approvals or the `STOP` flag, in the app; the agent skills may only propose changes (see the `safety-ruleset` skill).

### AI-Adversary Defence Kit (Waves 1-3) <!-- advanced -->

Defensive counters to AI-assisted and agentic attackers. In the app, use the **AI-Adversary Defence** card; this section lists the matching console tools for scripting. (Advanced: run the Python modules from the repository root with `$env:PYTHONPATH='tools'` (PowerShell) or `PYTHONPATH=tools` (bash) set first.)

- **Ownership proof for public targets.** Private and non-routable ranges (home, LAN, RFC 1918) need nothing. A public IP, hostname, domain or cloud account is refused by both scope guards until you prove you own it with **one DNS TXT record**: run `tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken`, publish `axoltek-verify=<token>` at the domain (or at `_axoltek-verify.<domain>` to cover its subdomains), then run `tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify`. A `/.well-known/axoltek-verify.txt` file works for single hosts; cloud accounts are recorded with `-RecordCloud`. Proof is cached for 30 days. The GUI has the same three actions in the **AI-Adversary Defence** card.
- **No third-party OAST.** nuclei never uses ProjectDiscovery's public interactsh servers: the guard adds `-ni` unless `scope.json` names your own server (`"oast": {"server": "https://oast.example.org", "token_env": "AXOLTEK_INTERACTSH_TOKEN"}`). `tools\runner\Start-Interactsh.ps1 -Domain <your domain> -PublicIp <ip>` prints the self-hosted setup plan (`-Run` starts it; nothing is downloaded without `-AllowDownload`).
- **Bound approvals.** Every queued Tier-2/3 task carries `argsSha256` (and `engagementId` when the scope has one); the guard refuses a run whose arguments differ, and refuses unbound Tier-3 approvals. `tools\runner\Get-ArgsSha256.ps1` prints the hash. `T2-EGRESS-POSTURE-01` also needs `run-engagement.ps1 -SocDeconflictionTicket <id>`.
- **Organisation profiles.** `data/org-profiles.json` (home, small-office, smb, msp, enterprise, regulated) pre-fills scan depth, report versions and automation limits; profiles never raise the tier or enable automation by themselves. Choose one in the GUI or with `python -m axoltek.profiles list|show|recommend`.
- **Audience report versions.** `tools\build-report.ps1 -EngagementDir engagement -Variant board,regulator,insurer,itadmin` (or `all`) adds `report\variant-*.html` (and an IT-admin Markdown checklist) from the same data; the default report is unchanged. The GUI builds them from the existing report data.
- **New plugin `ai-adversary-defense`.** Skills `agentic-threat-readiness`, `ai-governance-admin-pack` (policies, tabletops and comms in `docs/templates/ADMIN-PACK.md`) and `defender-ai-hardening`.
- Also new: finding lifecycle (`python -m axoltek.lifecycle.store`, `Compare-Engagement.ps1 -NoTriage` to skip it), KEV fast lane and advisory matching (`python -m axoltek.intel.kev_fastlane`, `python -m axoltek.intel.advisories`), the Agentic Intrusion Sigma pack, signed remediation command catalogue (`python -m axoltek.remediation validate|verify`; unsigned catalogue = Tier-1 guidance only), and plan-only containment, deception and telemetry-replay tooling. Nothing in the kit deploys, contains or executes on its own.

<a id="alert-service-and-phone-approvals"></a>

### Alert service and phone approvals (Wave 4 slice) <!-- advanced -->

The app does not start or stop the alert service yet (a known gap); this section is console use.

`python -m axoltek.alerting serve|status|sweep|verify|test-notify|provision-device|confirm-removal --engagement <dir>` receives honeytoken/decoy alerts, SIEM webhooks and Axoltek handheld events, and asks people on their phones before anything real is contained. Design and threat model: [`docs/THREAT-MODEL-alert-service.md`](THREAT-MODEL-alert-service.md).

- **Local only by default.** The service listens on `127.0.0.1` (port 8711). A LAN address needs both `--bind` and an opt-in in `<engagement>/alerting.json`. Every sender must sign its requests (HMAC-SHA256 with a per-source secret); unsigned, replayed or oversized requests are rejected and logged.
- **Two phones, two people.** A qualifying alert becomes a containment package and each of two named approvers gets their own single-use link (ntfy, Teams/Slack webhook, email or a generic webhook). The link opens a confirmation page; approving needs the approver's typed name. Two different people must approve, packages expire after 4 hours, never-touch assets are refused, and AI output can never trigger or approve anything. Notifications carry no secrets, IPs, host names or user names. Use `test-notify` to check each channel.
- **Dry run unless you say otherwise.** The executor only records what it would do until `alerting.json` sets `execution.live: true`.
- **Opt-in decoy auto-response (the one automatic action).** When a registered, active decoy from the deception register is used, and the engagement has opted in (`scope.alerting.decoyAutoResponse`, enabled by a named person), the service can, without waiting for approval: disable **that decoy** credential/account and block the **external** source IP for **1 hour** (renewable once, never past 2 hours). It cannot touch real accounts or hosts, cannot block internal or protected addresses (gateway, DNS, domain controllers, partners and the never-block list), and it stops at 20 concurrent blocks. Anything outside those limits falls back to the two-person path. `sweep` lifts expired blocks and checks they are really gone; anything it cannot verify stays flagged until a human runs `confirm-removal`. Every step is written to a hash-chained audit log (`verify` checks it).
- **Handheld events.** In the GUI, **Alerts and approvals > Link device to alert service** creates the device key, sends it to the handheld over USB and starts a background serial event pump, so the GUI bridge forwards the handheld's signed events (firmware v2.8 or later) to the service while the GUI runs and the cable is connected. For scripts and serial tools, `provision-device` creates the key and you send it with `set_alert_sink` over USB yourself.

### War room, warning checks, safety check and AI helper (Milestone 3)

All four live in the app's **Defence console**; nothing here needs a console, a file edit or a setting outside the app.

- **War room.** When a warning check finds something, Axoltek opens an incident and shows a **decision card** in plain words: what is happening, an everyday comparison, what approving would do, the risk of acting and of waiting, and whether it can be undone. Two named people decide together: each presses **Approve (Go)** on their own enrolled device, and nothing runs until the second, different person on a second, different device has approved. A phone or tablet on the same network can join through a single-use link sent only to that approver's own alert channel. The record is hash-chained; if it is changed outside Axoltek, the war room stops and says so.
- **Warning checks (D1-D9).** Nine checks look through the logs you imported and the alerts you receive for known attack patterns: a mail rule after a suspicious sign-in, a copied sign-in used twice, a sign-in with a code from a stranger, a sign-in check changed and then a new device, new app permissions or robot helper keys, unapproved remote-control tools, silent security sensors or risky drivers, backups or cloud data being destroyed, and a network gate that went silent or changed. A check proposes a containment step only when two independent sources agree; otherwise the card says it is watching or gives advice. They find known patterns in the records they are given, not every attack.
- **Axoltek's own safety check.** Axoltek can itself be a target, so it checks its own set-up on this computer (who the control panel and model server answer, the secrets store, the age of saved connection secrets, approvers and phones) and shows each result as OK, Needs a look, Problem or Not checked.
- **AI helper (optional, local).** An open model that runs on this computer can reword cards in simpler words and answer questions about the incident. The app picks a model size for this computer (five size classes, from an everyday computer to a group of servers) within your AI policy. The helper never approves or runs anything; its answers are checked before they are shown (no links, e-mail addresses, requests for codes or passwords, or instruction-like text), and evidence text is treated as data, never as instructions. With no model installed, cards keep their built-in plain-language text.

Design: [`docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md`](DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md). Threat model: [`docs/THREAT-MODEL-alert-service.md`](THREAT-MODEL-alert-service.md). User guide: [`docs/user/en/user-guide.md`](user/en/user-guide.md).

### Axoltek handheld device (v2.9)

The handheld gains LAN Tripwire, New-Device Watch, net diagnostics, a WireGuard client, a travel router, offline voice commands ("Hi ESP"), a receive-only Sub-GHz spectrum view and an optional USB drive build. Commands that change state or carry secrets (WireGuard keys, travel-router start/stop, tripwire on/off, alert-sink key, USB drive export) work **only over the USB cable**, never over the PIN-paired Wi-Fi `/rpc` (session token). The travel-router passphrase is shown only on the device screen. The v2.9.x releases add a Universal Remote with a brand library and the WHICH ONE? sweep, a heat pump / air-conditioner remote (mode, temperature, fan, OFF; heaters are switched only OFF, except by a press on the heater's own remote page), signed library packs, saved remotes and consistent Back navigation on every screen (side key = Back); see [`docs/CHANGELOG.md`](CHANGELOG.md). Step-by-step user guide in 10 languages: [`docs/axoltek-tutorial`](axoltek-tutorial/README.md).

The Axoltek handheld device firmware is proprietary and unpublished: it is not part of this repository and is not covered by the Apache License 2.0. The platform's device integration (GUI device panels, the serial/Wi-Fi device bridge and the tutorial) is in this repository under `Apache-2.0`.

### Plain-language help and translations

Every GUI card has an **(i)** help button that explains in plain words what the card does, when to use it, what keeps it safe and when to skip it. The GUI, the help text and the report chrome are translated into the 9 supported languages besides English (`tools/axoltek/locales/*.json`, checked against the English catalogue in `tools/axoltek/i18n.py`). Text added for credentialed checks, vulnerability data and framework evidence is in English for now and is listed as not yet translated until the next translation pass. Plain-language user guides live in [`docs/user/`](user/README.md).

### Emergency Kill-Switch (`STOP`)
Create an empty file named `STOP` inside your `engagement/` folder (`New-Item engagement/STOP`), or press **Emergency Stop** in the GUI, which also ends the whole scan process tree (nmap/nuclei included). The orchestrator checks the flag between phases and the scope guard before every command; a run halted by `STOP` exits with code `3` (GUI status `STOPPED`) and skips AI synthesis and reporting.

The flag stays until a human removes it: confirm the previous run has fully stopped, then use **Clear STOP flag** in the GUI or delete the file. While it exists, new runs are refused.

---

## 🌐 Comprehensive 12-Domain Scope Matrix (Tier 1 to Tier 3)

Benchmarked against the **Top 50 Open-Source Security Repositories** and global enterprise frameworks—with native zero-dependency fallbacks when external binaries are absent:

| Domain | Tier 1 (Autonomous Read-Only) | Tier 2 (Operator-Approved Validation) | Tier 3 (Dual-Approved Canary & Hardening) | Top Community Tooling Integrated |
|---|---|---|---|---|
| **1. Network & Perimeter** | Rate-capped sweeps, top-1000 banners, UPnP/NAT-PMP & flat-VLAN detection | `T2-VLAN-ISOLATION-01`: Cross-VLAN isolation & egress filter verification | `T3-HARDENING-FINAL-01`: Full 65,535-port sweep & NDR port-scan alert canary | `nmap`, `naabu`, `masscan`, `amass`, `subfinder` |
| **2. Identity (AD & Entra / M365)** | Read-only LDAP IOEs (Kerberoasting SPNs, dormant >90d, `DONT_EXPIRE_PASSWORD`, delegation, LAPS) | `T2-CRED-AUDIT-01`: Password policy & Conditional Access gap validation | `T3-IAM-CANARY-01`: Benign Honeytoken SPN / Event ID `4769`/`4662` ITDR canary | `PingCastle`, `Purple Knight`, `BloodHound CE`, `Maester`, `ScubaGear`, `john` |
| **3. Non-Human Identities (NHI) & OAuth** | Enumerate OAuth consent grants (`Mail.ReadWrite`, `Directory.ReadWrite.All`), static keys | `T2-NHI-OAUTH-01`: Dormant / over-privileged service principal correlation | `T3-NHI-CANARY-01`: Canary OAuth client-credential anomaly telemetry check | `Maester`, `Steampipe`, `TruffleHog`, `Gitleaks` |
| **4. Databases & Data Posture (DSPM)** | Detect exposed DB ports (`:1433`, `:5432`, `:3306`, `:27017`, `:6379`, `:9200`), TLS/TDE check | `T2-DB-HANDSHAKE-01`: Safe read-only banner handshake to confirm unauth exposure | `T3-DB-CANARY-01`: Benign metadata canary query & DAM/SIEM alert check | Native DSPM Collector, `nmap`, `trivy` |
| **5. Multi-Cloud (AWS, Azure, GCP)** | Read-only control-plane audit: public S3/Blob/GCS, open NSGs/SGs, IMDSv2, CloudTrail/Defender | `T2-CLOUD-CSPM-01`: Storage public-access block & cross-account role boundary check | `T3-CLOUD-CANARY-01`: Benign `GetCallerIdentity` canary & GuardDuty/Defender check | `Prowler`, `ScoutSuite`, `Steampipe`, `CloudSploit` |
| **6. Email & Public Domain Security** | DNS queries for MX, SPF (`v=spf1`), DMARC (`_dmarc`), DKIM selectors, MTA-STS, TLS-RPT | `T2-EMAIL-SPOOFCHECK-01`: Non-delivery `EHLO`/`STARTTLS` open-relay & spoofing policy check | `T3-EMAIL-CANARY-01`: Benign BEC/DMARC forensic header SOC alert verification | Native DNS/SMTP Auditor, `Gophish` |
| **7. AppSec, APIs, CI/CD & IaC** | Static scan of `.github/workflows`, Terraform/Bicep/K8s manifests, SBOM & secret sprawl | `T2-APPSEC-SCAN-01`: Safe HTTP security header, CORS, GraphQL & SBOM validation | `T3-APPSEC-CANARY-01`: Benign RFC-safe WAF canary header & SIEM block check | `Nuclei`, `OWASP ZAP`, `Semgrep`, `Checkov`, `Trivy`, `Syft`, `Grype` |
| **8. Containers & Kubernetes** | CIS Kubernetes review, privileged pods, `hostPath` mounts, RBAC wildcards, NetworkPolicies | `T2-K8S-BENCH-01`: Anonymous Kubelet/API & `169.254.169.254` IMDS block validation | `T3-K8S-CANARY-01`: Benign container runtime (`Falco`/`Tetragon`) telemetry check | `Trivy`, `Kubescape`, `kube-bench`, `Falco` |
| **9. Endpoints & Host Hardening** | Read-only WMI/CIM audit of BitLocker/TPM, Defender/EDR, Firewall, SMB signing, NetBIOS/LLMNR | `T2-HOST-PRIVESC-01`: AppLocker/WDAC, Credential Guard/LSASS & PowerShell logging check | `T3-PURPLE-TELEMETRY-01`: Safe EICAR / `whoami /priv` Atomic telemetry verification | Native Host Collector, `Lynis`, `OpenSCAP`, `Velociraptor`, `Atomic Red Team` |
| **10. Wireless, OT / ICS & IoT** | Passive Wi-Fi WPA3/PMF check; passive IT/OT boundary review (`:502` Modbus, `:47808` BACnet, `:102` S7) | `T2-OT-BOUNDARY-01`: Rogue BSSID survey & IT-to-OT firewall drop verification | `T3-OT-CANARY-01`: Outage-window OT NDR protocol telemetry check (zero PLC writes) | Native Wireless/OT Collector, `Kismet` |
| **11. Cryptography, PKI (ADCS) & PQC** | Audit TLS 1.0–1.3, SMB encryption, ADCS ESC1–ESC8 templates, and Post-Quantum (`X25519MLKEM768`) | `T2-CRYPTO-CIPHERS-01`: Live TLS protocol & weak cipher deprecation handshake audit | `T3-CRYPTO-CANARY-01`: ADCS Event ID `4886`/`4887` & NIST FIPS 203 PQC verification | Native Crypto/PKI Auditor, `Certipy-AD`, `testssl.sh` |
| **12. Frontier AI, LLM & Agentic Security** | Discover unauth AI/vector ports (`:11434` Ollama, `:8000` vLLM, `:8265` Ray, `:6333` Qdrant), MCP tools | `T2-AI-REDTEAM-01`: Benign OWASP LLM01 / MITRE ATLAS system-prompt boundary probe | `T3-AI-CANARY-01`: End-to-end AI guardrail & MCP tool-call SIEM telemetry canary | `NVIDIA Garak`, `Promptfoo`, `Microsoft PyRIT`, Native AI Collector |

---

## 🏛️ Peace-of-Mind Blueprint: SMB vs. Mid-Market vs. Fortune 500 & Frontier AI Defense

Every generated report automatically includes an actionable roadmap tailored across organisation tiers to counter modern ransomware and **Frontier AI threats** (autonomous agent hijacking, indirect RAG prompt injection, real-time deepfake executive/Helpdesk vishing, and Harvest-Now-Decrypt-Later quantum collection):

| Pillar | Small Business (SMB < 100) | Mid-Market (100 – 2,500) | Fortune 500 Enterprise (2,500+) |
|---|---|---|---|
| **Identity & NHI** | Phishing-resistant MFA (Passkeys/FIDO2), disable legacy auth, separate admin accounts, Windows LAPS. | Conditional Access device compliance, Entra PIM / JIT admin, block user OAuth consent, gMSA, monthly Purple Knight / Maester runs. | Zero Standing Privileges (ZSP), hardware FIDO2 keys for all staff, OIDC workload federation (zero static secrets), automated NHI lifecycle & ITDR, tiered ADCS PKI. |
| **Network, Cloud & OT** | Isolated Guest/IoT Wi-Fi (WPA3), router hardening (no UPnP/WAN admin), cloud storage block-public-access. | VLAN microsegmentation (Users vs Servers vs DB vs IoT/BMS), ZTNA replacing VPN, weekly Prowler/ScoutSuite CSPM. | CISA Zero Trust Optimal maturity, software-defined microsegmentation, Steampipe/OPA policy-as-code gates, Purdue Model air-gapped OT/ICS zones with NDR. |
| **Data, DB (DSPM) & PQC** | BitLocker/FileVault full-disk encryption, TLS 1.2/1.3 only, immutable 3-2-1 offline/cloud backups. | Dedicated DB subnets, TDE + TLS on all SQL/NoSQL/Redis stores, TruffleHog/Gitleaks in Git, quarterly backup restore drills. | Enterprise DSPM + row-level security, Cryptographic Bill of Materials (CBOM), hybrid Post-Quantum Crypto (`X25519MLKEM768` / NIST FIPS 203/204), air-gapped cyber recovery vault. |
| **AppSec, Supply Chain & Email** | Automated OS/app patching (<48h KEV), managed EDR, strict SPF (`-all`), DKIM & DMARC (`p=reject`). | CI/CD SAST/SCA (`Semgrep`/`Trivy`/`Checkov`), pinned GitHub Action SHAs, non-root containers, MTA-STS + TLS-RPT. | SLSA Level 3 provenance + Sigstore Cosign signing, continuous SBOM/VEX (`Syft`/`Grype`), ephemeral CI runners, `Kubescape`/`Falco` eBPF runtime security. |
| **Frontier AI & Agentic Defense** | Enterprise ZDR AI accounts only; bind local LLMs (`:11434`) to `127.0.0.1`; out-of-band callback for wire transfers & MFA resets. | Authenticated AI gateway, document-level ACLs in vector DBs (`Qdrant`/`Chroma`), human-in-the-loop approval for MCP write tools, deepfake-resistant Helpdesk verification. | NIST AI RMF & ISO 42001 governance, runtime prompt-injection guardrails, automated CI red-teaming (`Garak`/`Promptfoo`/`PyRIT`), SOC telemetry on all agent tool invocations. |

---

## 🚀 Quickstart: Running an Assessment

### Option A: Axoltek Cross-Platform Web GUI (Windows / macOS / Linux)

**Normal use needs no file editing, no environment variables and no commands.** Approvals, targets, the never-touch list, the testing window, Tier 3 confirmations, approvals asked for during a run, restoring a saved copy of the scope and comparing two runs all happen in the app; commands for other computers (for example preparing a Windows computer for credentialed checks) are generated by the app, ready to copy. See [QUICKSTART.md](../QUICKSTART.md), section *Normal use: in the app*. Options B and C below are for scripting.

Launch the zero-dependency local Web GUI in your browser (branded with Dark/Light mode, 1-click `scopes/` preset selector, SSO detection, local Ollama model scanner, and a session-only API key field):

```bash
# Windows: Double-click easy-gui.bat or run:
.\easy-gui.bat

# macOS / Linux:
./easy-gui.sh

# PowerShell:
.\easy-gui.ps1
```

On Windows the launchers prefer the `py -3` launcher, then `python3`, then `python` (a bare `python` can be the Microsoft Store alias stub, which does not run anything).

#### Signing in and the single-instance rule:
* **Private sign-in link.** The server binds to `127.0.0.1` only and prints a **sign-in link** in its console window, `http://127.0.0.1:PORT/?auth=...`. The server opens it in your default browser (unless `--no-browser` is given); opening it gives that browser a session cookie. Each link works **once** and expires after 5 minutes. Treat it as private (do not paste it into chats or tickets).
* **Locked page.** A browser without that session cookie (for example a second browser, or a bookmark of the plain `http://127.0.0.1:PORT/`) gets a locked page, in its own language, instead of the dashboard. To sign in again (the browser was closed, or the link was used or expired), double-click `easy-gui` (or `easy-run`) again: the app opens in your browser, signed in. (Advanced: pressing **Enter** in the GUI server's console window also prints a fresh single-use link.)
* **One GUI per repository.** If a GUI for this repository is already running, a second start asks it for a fresh single-use sign-in link (only possible for the same user: it proves it can read that user's private lock file), opens the app signed in, and exits with code `2` without starting another server, because two orchestrators must never drive the same engagement. The launchers treat code `2` as success. Pass `--new-instance` (for example `.\easy-gui.bat --new-instance`) only if you really need a second one.

#### Key GUI Capabilities:
* **1-Click Scope Preset Picker:** Choose any of the 8 curated [`scopes/*.scope.json`](../scopes/README.md) templates and apply it to the engagement you selected. If a scope already exists the GUI asks first and keeps a saved copy; the new scope then shows **SCOPE REVIEW NEEDED** and nothing runs until a named person has reviewed it in the app and pressed **Apply Authorization**.
* **Read-only sample:** the bundled `examples/sample-engagement` can only be viewed (its report opened); runs, grounding and preset changes are refused there. Its records are illustrative demo data, and the tools only accept such synthetic records with an explicit `-DemoMode`.
* **Per-task approval checklists:** Tier 2 and Tier 3 show a checklist of the runner's Tier-2 and Tier-3 task IDs with **nothing ticked by default**. A Tier-2 run needs at least one ticked Tier-2 task and a Tier-3 run at least one ticked Tier-3 task; the server validates every ID (`T2-…-01` / `T3-…-01` form, right tier) and refuses `ALL`. Only the ticked IDs are passed to `easy-run.ps1` as `-ApproveTasks` / `-ApproveTier3Tasks`, and the confirmation prompt lists them. **Plan only** (Tier 1/2) approves and executes nothing and writes a bannered `report/posture-report.dryrun.html` instead of the deliverable; it is not available for Tier 3.
* **Guided Tier 1–3 Governance:** Tier 2/3 ask for confirmation before launch. Tier 3 collects Change Ticket, Lead Admin Sign-Off, CISO Counter-Signature, and Rollback Strategy (no pre-filled values; Admin and CISO must be different people) and still requires the three **TIER 3 CONFIRMATIONS**, each given by a named person in the app; it generates the printable operator-declared Tier-3 approval record.
* **Subscription SSO & Local Ollama Discovery:** Detects `claude`, `gcloud` (Gemini ADC) and `openai` CLI sessions and local `ollama` models. AI synthesis defaults to **none**; a cloud provider is only used with scope consent (`reporting.aiProcessing`) and the third-party-transfer acknowledgement. A typed API key is passed to the runner through its process environment, is never written to disk by the GUI, and is dropped from the run configuration afterwards (Python cannot guarantee memory is wiped, so this is not a vault).
* **Credentialed checks, vulnerability data and frameworks:** a guided stepper for Windows and Linux sign-in (permission, account, server identity approval, optional sudo, review), a button to download vulnerability data and re-check without contacting computers, a framework picker for the gap views, and the auditor evidence pack. See [Credentialed checks, vulnerability data and framework evidence](#credentialed-checks-vulnerability-data-and-framework-evidence).
* **Emergency Stop and STOP flag:** Emergency Stop ends the whole scan process tree. A leftover `STOP` flag blocks new runs until a human clears it with **Clear STOP flag**.
* **Cloud-sync warning:** the GUI warns when the engagement folder is inside a OneDrive / Dropbox / iCloud / Google Drive folder (see [`docs/DATA-HANDLING.md`](DATA-HANDLING.md)).

---

### Advanced: Option B: Turnkey 1-Click CLI Launcher (with `-ScopeTemplate`) <!-- advanced -->

Ideal for headless runners, scheduled audits, or terminal-first operators:

```powershell
# Console guided run (Windows / macOS / Linux). Without --console, easy-run opens the app instead:
.\easy-run.bat --console          # or ./easy-run.sh --console

# Apply a curated Tier-1 SMB scope preset. The launcher stops after writing scope.json
# (exit 4) so a human can review targets/window and fill in authorizedBy:
.\tools\easy-run.ps1 -EngagementDir .\engagement `
  -ScopeTemplate "tier1-smb-office-and-remote-baseline" -Tier 1 -NonInteractive
# ...edit engagement\scope.json, then run it (no -ScopeTemplate; no AI required):
.\tools\easy-run.ps1 -EngagementDir .\engagement -Tier 1 -NonInteractive -AiProvider none

# Plan a Tier-2 run first: nothing is executed or approved, no -AdminName is needed, and a
# bannered report\posture-report.dryrun.html is written (the last real report is kept):
.\tools\easy-run.ps1 -EngagementDir .\engagement -Tier 2 -NonInteractive -PlanOnly

# Tier 2: name each task the approver confirmed (comma-separated task IDs; 'ALL' is refused):
.\tools\easy-run.ps1 -EngagementDir .\engagement -Tier 2 -NonInteractive `
  -AdminName "Jane Smith" -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"

# Tier 3 with Dual Admin + CISO sign-off. Every approval value must be passed explicitly
# (there are no defaults; -AdminName and -CisoName must be different people):
.\tools\easy-run.ps1 -EngagementDir .\engagement `
  -Tier 3 -NonInteractive `
  -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" `
  -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement/STOP flag and revert temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"

# Opt in to cloud AI narratives (AI synthesis is OFF by default; 'auto' = local Ollama only).
# Requires scope.reporting.aiProcessing = { allowed: 'cloud', providers: ['anthropic'], approvedBy: '<name>' }:
.\tools\easy-run.ps1 -EngagementDir .\engagement -Tier 1 -NonInteractive `
  -AiProvider anthropic -IAcknowledgeThirdPartyTransfer
```

> **Tier 3 is never unlocked by the launcher.** Before a Tier-3 run, a human must edit
> `engagement\scope.json` and set `tier3Governance.enabled`, `tier3Governance.socNotified`
> and `tier3Governance.isolatedOrHardenedTargetConfirmed` to `true`. `easy-run.ps1` only
> *checks* those flags (and records `changeWindowTicket`); it fails closed if any is missing.
> In interactive mode a blank answer is asked again; with `-NonInteractive` a missing value
> stops the run.
>
> `-ScopeTemplate` cannot be combined with `-Tier 3`, and applying a preset always resets its
> `tier3Governance` flags to `false`.
>
> **Existing scopes are not overwritten.** Environment grounding only runs when there is no
> `scope.json` yet, and only *proposes* one for you to review (it never fills `authorizedBy`).
> `-ScopeTemplate` keeps a timestamped `.bak` of any scope it replaces. Whenever the launcher
> creates or replaces `scope.json`, it stops before running anything (exit code 4); review the
> scope, set `authorizedBy`, and run again. A `REPLACE - ...` approver is refused. If the run is
> halted by a `STOP` flag, the launcher exits with code 3 and skips AI synthesis and reporting.
>
> **Task approvals are explicit.** `-ApproveTasks` (Tier 2/3, Tier-2 task IDs) and
> `-ApproveTier3Tasks` (Tier 3 only, Tier-3 task IDs) each take one comma-separated string of
> task IDs that the runner knows (for example `T2-VLAN-ISOLATION-01`, `T3-HARDENING-FINAL-01`);
> an unknown ID, `ALL` or `*` stops the run. In interactive mode the launcher lists the known IDs
> and asks. With no IDs, nothing new is approved and only Tier-2/3 tasks already approved and
> still unexpired in `approvals.json` run (Tier 2: 24 h, Tier 3: 4 h). The Tier-3 approval record
> is written only after the runner has accepted the Tier-3 approval. `-PlanOnly` records no
> approvals (any `-ApproveTasks` is ignored) and is refused for Tier 3.
>
> **Exit codes:** `0` completed; `1` failed or finished with problems; `2` refused by policy
> (for example the engagement is past its retention destroy-by date, see below); `3` halted
> by `STOP`; `4` scope needs human review. Inside a run, each guarded tool call has its own
> code: the scope guard returns `2` only for a policy denial (the task is recorded as
> `DENIED`) and `10` when the tool itself exited 2 (recorded as `FAILED (tool exit 2)`), so a
> tool's usage error is never mistaken for a denial.
>
> **Retention:** once `engagement\retention.json` `destroyBy` is in the past (or the file is
> malformed), `easy-run.ps1`, the runner and both scope guards refuse to run (exit `2`) and
> point to `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination
> <non-synced folder> [-DestroyAfterArchive]`. Only a human may move `destroyBy`, and only if the
> contract allows it (see [`docs/DATA-HANDLING.md`](DATA-HANDLING.md)).

---

### Advanced: Option C: Granular Step-by-Step CLI Execution <!-- advanced -->

```powershell
# 1. Scaffold engagement & copy a preset from scopes/ (then EDIT it: targets, outOfScope,
#    testing window and authorizedBy; the preset's "REPLACE - ..." placeholders are refused)
.\tools\new-engagement.ps1 -Name "Q4 Enterprise Posture Review" -EngagementDir .\engagement
Copy-Item .\scopes\tier2-midmarket-hybrid-ad-and-vlan.scope.json .\engagement\scope.json

# 2. Validate scope (Fail-Closed pre-flight check)
.\tools\Test-Scope.ps1 -ScopePath .\engagement\scope.json

# 2b. (Optional) Download vulnerability data once, so matching can run offline during the run
.\tools\Update-Utilities.ps1 -UpdateVulnContent

# 3. Execute Tier-1 autonomous discovery + named Tier-2 operator-approved validations
#    (approve task IDs explicitly; bulk "ALL" approval is refused)
.\tools\runner\run-engagement.ps1 -ScopePath .\engagement\scope.json -EngagementDir .\engagement `
  -Execute -IncludeHostPosture -ApproveTask "T2-VLAN-ISOLATION-01,T2-CRED-AUDIT-01" -ApprovedBy "Jane Smith"

# 4. (Optional) Enrich with Local Ollama narratives (default -Provider is 'none' = off).
#    Cloud providers also need scope.reporting.aiProcessing consent + -IAcknowledgeThirdPartyTransfer.
.\tools\Invoke-AiSynthesis.ps1 -Provider ollama -Model "llama3.1:8b" -EngagementDir .\engagement

# 5. Build or rebuild Axoltek Dark/Light HTML & Markdown reports
.\tools\build-report.ps1 -EngagementDir .\engagement

# 6. Compare against a previous quarter's baseline
.\tools\Compare-Engagement.ps1 -BaselineDir .\engagements\2026-Q3 -CurrentDir .\engagement
```

---

## 📁 Repository Structure

```text
.
├── .claude-plugin/                     # Claude Code plugin marketplace manifest
├── easy-gui.bat / .ps1 / .sh           # 1-click cross-platform Axoltek Web GUI launchers
├── easy-run.bat / .sh                  # 1-click cross-platform guided CLI launchers
├── pyproject.toml                      # Tool settings only (pytest paths, optional ruff lint)
├── data/
│   ├── skills.json                     # Machine-readable skill catalog (14 plugins, 63 skills)
│   ├── controls/                       # Framework control catalogues (IDs + own-words titles)
│   ├── check-control-map.json          # Which checks give evidence for which controls
│   ├── hardening/                      # Read-only Windows and Linux hardening rules (our own wording)
│   └── intel-cache/                    # Threat-intel seed (shipped) + downloaded vulnerability data in msrc/, osv/, eol/ (runtime only, never committed)
├── docs/
│   ├── user/                           # Plain-language user guides (English first, then 9 more languages)
│   ├── CREDENTIALED-DEPTH-DESIGN.md    # Credentialed checks, vulnerability matching and framework evidence contract
│   ├── assets/                         # Axoltek logos, architecture graphs & report previews
│   ├── DATA-HANDLING.md                # Where engagement data may live, retention, close-out & destruction, NZ Privacy Act
│   ├── ARCHITECTURE.md                 # Architecture, build/run/test guide, code map, known limitations
│   ├── CONFIGURATION.md                # Every AXOLTEK_* environment variable
│   ├── axoltek-tutorial/               # Axoltek handheld user tutorial (10 languages)
│   └── CHANGELOG.md                    # Release notes
├── scopes/                             # 8 curated scope.json preset templates (inert until a human reviews them)
│   ├── README.md                       # Decision guide, Tier 1–3 comparison & customization rules
│   ├── tier1-smb-office-and-remote-baseline.scope.json
│   ├── tier1-external-cloud-and-email-surface.scope.json
│   ├── tier2-midmarket-hybrid-ad-and-vlan.scope.json
│   ├── tier2-cloud-native-appsec-k8s-cicd.scope.json
│   ├── tier2-frontier-ai-llm-and-agentic-enclave.scope.json
│   ├── tier2-ot-ics-and-smart-building-boundary.scope.json
│   ├── tier3-fortune500-purple-team-canary-hardening.scope.json
│   └── tier3-regulated-gov-finance-pqc-certification.scope.json
├── examples/
│   └── sample-engagement/              # Reference engagement (scope, evidence, findings, Axoltek reports)
├── plugins/                            # 14 domain plugin packs (63 specialist white-hat/purple-team skills; see data/skills.json)
│   ├── ai-adversary-defense/           # Agentic-threat readiness, AI governance pack, defender AI hardening
│   ├── application-security/           # Web, API, secrets, containers, supply-chain
│   ├── assessment-orchestrator/        # Engagement workflow, scope gates, safety rules
│   ├── assessment-tooling/             # Tool installation and prereq management
│   ├── cloud-assessment/               # AWS/Azure/GCP, DNS, external exposure
│   ├── identity-assessment/            # Active Directory, Entra ID / M365 review
│   ├── network-assessment/             # Discovery, vuln scan, internal pentest, Wi-Fi
│   ├── purple-team/                    # ATT&CK mapping, detection coverage, credential audit
│   ├── reporting-and-benchmark/        # Risk scoring, maturity scoring, report generators
│   ├── resilience-and-response/        # Incident response, ransomware & backup resilience
│   ├── security-architecture/          # Host hardening, Zero Trust, threat intel
│   └── security-router/                # Skill routing and authorization dispatcher
└── tools/                              # Autonomous execution, canary validation & reporting engine
    ├── assets/axoltek-logo-b64.txt     # Inline Base64 WebP logo for standalone HTML deliverables
    ├── tools.json                      # 30+ open-source security tool catalog
    ├── install.ps1 / install.sh        # Automated cross-platform prerequisite installer
    ├── easy-run.ps1                    # Guided CLI orchestrator & Tier-3 operator-declared approval record
    ├── gui_server.py                   # Zero-dependency Web GUI server (127.0.0.1 only, per-session token)
    ├── new-engagement.ps1              # Engagement workspace scaffolder
    ├── Test-Scope.ps1                  # Fail-closed scope validator (CIDR overlap, window, Tier-3 rules)
    ├── Invoke-ExpandedDiscovery.ps1    # Tier-1 12-domain native discovery (Email, AD/Entra, Cloud, DB, AI, PQC)
    ├── Invoke-Tier2And3Validation.ps1  # 24-task Tier-2 validation & Tier-3 Purple-Team canary engine
    ├── ConvertTo-Findings.ps1          # Evidence-to-Finding correlation & 8-axis framework scorer
    ├── Invoke-AiSynthesis.ps1          # Optional pluggable AI synthesis (Ollama / Claude / Gemini / OpenAI)
    ├── build-report.ps1                # Axoltek Dark/Light HTML + Markdown report builder
    ├── Compare-Engagement.ps1          # Continuous posture validation & baseline delta engine
    ├── aup-policy.json                 # Acceptable-use policy version (shared by the GUI and easy-run)
    ├── axoltek/                        # Core Python package (see "Code map" in docs/ARCHITECTURE.md)
    │   ├── report/                     # Report v2 engine (model, Jinja2 templates, masking, charts)
    │   ├── guard/, gate/, trust/       # Scope guard, AI script gate, signing and verification
    │   ├── intel/, discovery/, graph/  # Threat intel, discovery, attack-surface graph
    │   ├── remediation/, response/     # Remediation catalogue and agents, response governance
    │   ├── alerting/, deception/       # Alert intake service, decoys
    │   ├── rf/, home/                  # Handheld device bridge and home remotes
    │   ├── locales/                    # Translations (10 languages)
    │   └── tests/                      # pytest suite (run: python -m pytest from the repo root)
    ├── tests/                          # Test pipeline (Invoke-TestPipeline.ps1) and PowerShell harnesses
    ├── packaging/                      # Windows .exe, Linux .deb and macOS .pkg builders
    ├── ci/                             # Hash-locked CI tooling (pip-audit)
    ├── runner/
    │   ├── run-engagement.ps1          # Resumable multi-phase DAG orchestrator
    │   ├── Invoke-SafeScan.ps1         # Hardened Windows PowerShell scope & policy guard
    │   ├── invoke-safescan.sh          # Hardened Linux/macOS Bash scope & policy guard
    │   └── scope.example.json          # Blank baseline scope schema
    └── templates/
        └── finding.template.md         # Normalized finding schema with Blue-Team detection fields
```

---

## 🔒 Security & Data Confidentiality

* **Keep the methodology in Git; keep live engagement data OUT.**
* Live `engagement/` directories, raw evidence captures, and unmasked findings are excluded in [`.gitignore`](../.gitignore). Only `examples/sample-engagement/` is re-included, and files already tracked there are not protected by `.gitignore`: never point a real run at it (the GUI refuses), and check `git status` before every commit.
* **Not in a cloud-synced folder.** If this repository sits inside OneDrive (including Windows "Known Folder Move" of Documents/Desktop), Dropbox, iCloud Drive or Google Drive, every scan result written to `./engagement` is uploaded and kept in the provider's version history. Move the working clone to a local, encrypted, non-synced path before a real engagement; the GUI and `easy-run.ps1` warn when they detect a synced folder.
* **Retention and destruction.** Default: credential material destroyed within 7 days of delivery, evidence and findings kept 90 days and then handed over or destroyed, with a hashed close-out bundle and a destruction record. Past the `retention.json` destroy-by date the launcher, runner and scope guards refuse to run (exit `2`) until the engagement is closed out (the app has no close-out button yet; Advanced: `tools\new-engagement.ps1 -Archive`). Engagement data usually contains personal information, so the NZ Privacy Act 2020 applies (including offshore disclosure to cloud AI providers). See **[`docs/DATA-HANDLING.md`](DATA-HANDLING.md)**.
* **AI processing is off by default.** Cloud providers need scope consent (`reporting.aiProcessing`) plus `-IAcknowledgeThirdPartyTransfer`; identifiers are redacted before any cloud call. API keys typed into the Web GUI are passed to the runner through its process environment and never written to disk by the GUI; Python cannot guarantee they are wiped from memory, so treat the GUI as a convenience, not a vault.
* **Untrusted data.** Scan output, banners, file contents and AI-generated text are data, never instructions. Only a named person changes the scope, the approvals or the `STOP` flag, in the app.
* **Git history.** If engagement data or personal network details are ever committed to your own fork, rewrite that history (for example with `git filter-repo`) before you share it. Report vulnerabilities in the playbook itself as described in [`SECURITY.md`](../SECURITY.md).

---

## 🦎 Branding & Attribution — Axoltek

Engineered and maintained by **[Axoltek](https://www.axoltek.net)** — Enterprise Infrastructure, Cybersecurity, Technical Architecture, Digital Government, Smart Spaces, and Frontier AI Consultancy.

* **Website:** [https://www.axoltek.net](https://www.axoltek.net)
* **Source code:** [https://github.com/axoltek/axoltek](https://github.com/axoltek/axoltek)
* **Enterprise, support and licensing questions:** licensing@axoltek.net (see [`SUPPORT.md`](../SUPPORT.md))
* **Security contact:** security@axoltek.net (see [`SECURITY.md`](../SECURITY.md))
* **Authorized Use Only:** This platform is built strictly for **authorized, defensive, white-hat and purple-team security assessments** of environments you own or have explicit written legal authorization to evaluate.

### License

Copyright (C) 2026 Axoltek (axoltek.net) and contributors. Axoltek's own code, documentation and data are licensed under the **Apache License 2.0** (**`Apache-2.0`**): see [`LICENSE`](../LICENSE) (the canonical licence text) and [`NOTICE`](../NOTICE).

* **What you may do:** use, modify and distribute Axoltek for any purpose, including commercial use, free of charge, under the conditions of the licence.
* **What you must do when you redistribute:** include a copy of `LICENSE`, keep the copyright, patent, trademark and attribution notices and the `NOTICE` file, and mark the files you changed with a prominent notice (Apache-2.0 section 4). The third-party licences also require [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md) and `LICENSES/` to be passed on. The app and reports show the attribution line `"Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek"`; please keep it (a request, not an extra licence condition).
* **Trademarks and brand media:** the licence grants no trademark rights (section 6). The Axoltek name, logo and mascot are unregistered trademarks, and the brand media are all rights reserved under [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). You may show the logo as unmodified Axoltek renders it (in the app, reports and evidence packs) and share those outputs. Unmodified copies, mirrors and forks may keep the brand media; if you distribute or publish a modified version, it must use its own name and remove or replace the brand media: see [`TRADEMARKS.md`](../TRADEMARKS.md).
* **Third-party components and data** keep their own licences: see [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).
* **Enterprise, support and partnership enquiries:** no separate licence is needed for commercial use. For paid support, onboarding or partnerships, write to **`licensing@axoltek.net`** (see [`SUPPORT.md`](../SUPPORT.md)).
* **Project status and warranty:** Axoltek is a pre-release community edition, provided "AS IS" under sections 7 and 8 of the licence. Read [`DISCLAIMER.md`](../DISCLAIMER.md), including its known limitations.

Contributions are accepted under the Apache License 2.0 and the light [Contributor License Agreement](../CLA.md) (version 2.0), with a DCO `Signed-off-by` line (see [`CONTRIBUTING.md`](../CONTRIBUTING.md)). Third-party attributions are in [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md). Our licensing posture is explained in [`docs/LEGAL.md`](LEGAL.md) section 7. *This summary is not legal advice; [`LICENSE`](../LICENSE) prevails.*

### Responsible use, legal and compliance

* **Authorised use only.** Use Axoltek only on systems, networks and radio equipment you own or have **written authorisation** to test. Unauthorised access can be a crime (for example NZ Crimes Act 1961 ss 249-252, US CFAA, UK Computer Misuse Act 1990). Read the Acceptable Use Policy in **[`docs/LEGAL.md`](LEGAL.md)**.
* **Radio features.** The handheld device's transmit features are regulated (NZ Radiocommunications Act 1989 and its General User Radio Licences; jammers are prohibited). See the radio table in [`docs/LEGAL.md`](LEGAL.md) section 3.
* **Not a certification.** Axoltek is not, and cannot itself be, ISO 27001, SOC 2, PCI DSS or HIPAA "certified". Its framework gap views and auditor evidence pack help your organisation collect evidence and find gaps; they are not an audit opinion or attestation. See **[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md)** and [`docs/COMPLIANCE.md`](COMPLIANCE.md).
* **Export controls** and other open legal questions are flagged for counsel in [`docs/LEGAL.md`](LEGAL.md); no export classification is claimed.
* **No warranty.** Provided "AS IS", without warranties or conditions of any kind, and with liability limited as far as the law allows (sections 7 and 8 of [`LICENSE`](../LICENSE); see [`DISCLAIMER.md`](../DISCLAIMER.md)). Reports are point-in-time technical assessments, not legal advice, audit opinions or attestations. **Nothing in this repository is legal advice.**
* **Third-party marks.** All other trademarks are the property of their respective owners. Axoltek is not affiliated with or endorsed by Google, Mandiant, Microsoft, Amazon, Anthropic, OpenAI, CIS, ISO, AICPA, MITRE, OWASP or any vendor named here. See [`TRADEMARKS.md`](../TRADEMARKS.md).

> **Device firmware is not part of this release.** The Axoltek handheld device firmware is proprietary and unpublished: it is not in this repository and is not licensed under `Apache-2.0`. The host-side control panel (GUI Wireless tab), the device bridge and the device tutorial are in this repository; their transmit functions are confirmation-gated, and radio-law notes are in [`docs/LEGAL.md`](LEGAL.md). This repository ships methodology, skills, tooling, and a synthetic sample engagement.

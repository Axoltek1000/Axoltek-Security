# Engagement Scope Presets Library (`scopes/`)

<p align="center">
  <a href="https://www.axoltek.net">
    <img src="../docs/assets/axoltek-logo.png" alt="Axoltek Logo" width="88" />
  </a>
</p>

Every assessment executed by the **Axoltek Enterprise Security Posture & Purple-Team Platform** is deterministically bounded by a machine-readable `scope.json` contract enforced by `tools/Test-Scope.ps1` and `tools/runner/Invoke-SafeScan.ps1` (`invoke-safescan.sh` on Linux/macOS).

This directory provides **8 curated `scope.json` templates** (inert until a human reviews them and sets `authorizedBy`) covering **Tier 1, Tier 2, and Tier 3** across different organisational scales, architectures, and regulatory regimes.

> **Confidentiality Reminder:** Keep these sanitized templates in Git, and **never commit live `engagement/scope.json` files** containing real customer IPs or internal hostnames (`engagement/` is excluded via `.gitignore`).

---

## 🧭 Decision Matrix: Which Scope Template Should You Choose?

```mermaid
flowchart LR
    START(["Select Organisation\n& Engagement Goal"]) --> Q1{"Need Active Validation\nor Canary Telemetry?"}
    Q1 -->|"No — Zero-Disruption\nRead-Only Baseline"| T1{"Internal LAN or\nCloud/External Only?"}
    T1 -->|"Single Office / Wi-Fi + Email"| S1["01 · tier1-smb-office-and-remote-baseline"]
    T1 -->|"External Domains + AWS/Azure/GCP/Entra"| S2["02 · tier1-external-cloud-and-email-surface"]

    Q1 -->|"Yes — Operator-Approved\nTier-2 Validation"| T2{"Primary Technical\nEnvironment?"}
    T2 -->|"Hybrid AD + Entra + Multi-VLAN + DB"| S3["03 · tier2-midmarket-hybrid-ad-and-vlan"]
    T2 -->|"Web/API + Kubernetes + CI/CD"| S4["04 · tier2-cloud-native-appsec-k8s-cicd"]
    T2 -->|"Private LLMs + Vector DBs + MCP Agents"| S5["05 · tier2-frontier-ai-llm-and-agentic-enclave"]
    T2 -->|"Manufacturing / BMS / IT-to-OT DMZ"| S6["06 · tier2-ot-ics-and-smart-building-boundary"]

    Q1 -->|"Yes — Dual-Approved Final Hardening\n& 12-Domain SOC Canaries"| T3{"Regulatory &\nAudit Context?"}
    T3 -->|"Fortune 500 Full Purple-Team & SOC Audit"| S7["07 · tier3-fortune500-purple-team-canary-hardening"]
    T3 -->|"Gov / Finance / Healthcare / PQC readiness"| S8["08 · tier3-regulated-gov-finance-pqc-certification"]
```

| # | Preset File | Tier | Target Organisation Profile | Rate Cap | Credential Mode | Tier-3 Gate | Primary Focus & Safety Exclusions |
|---|---|---|---|---|---|---|---|
| **01** | [`tier1-smb-office-and-remote-baseline.scope.json`](tier1-smb-office-and-remote-baseline.scope.json) | **Tier 1** | **Small Business / Branch Office** (<100 Staff) | `400 pps` | `masked` | Locked | Single `/24` LAN/Wi-Fi, router UPnP/WAN-admin check, BitLocker/Defender/WPA3, local `:11434` AI check, SPF/DKIM/DMARC. Excludes VoIP desk-phone gateway. |
| **02** | [`tier1-external-cloud-and-email-surface.scope.json`](tier1-external-cloud-and-email-surface.scope.json) | **Tier 1** | **Cloud-First / SaaS / Distributed** (No LAN sweep) | `500 pps` | `masked` | Locked | External domains & edge IPs only: DNS/SMTP/SPF/DKIM/DMARC/MTA-STS/BIMI (Argon style) + AWS, Azure, GCP & Entra ID read-only posture. |
| **03** | [`tier2-midmarket-hybrid-ad-and-vlan.scope.json`](tier2-midmarket-hybrid-ad-and-vlan.scope.json) | **Tier 2** | **Mid-Market Hybrid Enterprise** (100–2,500 Staff) | `800 pps` | `masked` *(`values` needs a named `disclosureApprovedBy`)* | Locked | User, Server, DB & Guest/IoT VLANs; Purple Knight / PingCastle AD & Entra IOEs; NHI/OAuth grants; cross-VLAN isolation & safe DB handshakes. Excludes core switch `/28` & PBX. |
| **04** | [`tier2-cloud-native-appsec-k8s-cicd.scope.json`](tier2-cloud-native-appsec-k8s-cicd.scope.json) | **Tier 2** | **Software / FinTech / Engineering** (AppSec, K8s, CI/CD) | `600 pps` | `masked` | Locked | Staging APIs/apps, Kubernetes CIS & IMDSv2 hop-limit checks, Terraform/Bicep IaC, GitHub Actions SHA-pinning, SBOM/SCA. Excludes live payment webhooks. |
| **05** | [`tier2-frontier-ai-llm-and-agentic-enclave.scope.json`](tier2-frontier-ai-llm-and-agentic-enclave.scope.json) | **Tier 2** | **Enterprise AI Platform** (LLMs, Vector DBs, MCP Agents) | `300 pps` | `masked` | Locked | Ollama/vLLM/LiteLLM/Ray, Qdrant/Chroma/Milvus vector ACLs, MCP tool agency, controlled OWASP LLM Top 10 & MITRE ATLAS prompt-injection probes (`Garak`/`Promptfoo`/`PyRIT`). |
| **06** | [`tier2-ot-ics-and-smart-building-boundary.scope.json`](tier2-ot-ics-and-smart-building-boundary.scope.json) | **Tier 2** | **Manufacturing / Utilities / Smart Spaces** (ISA/IEC 62443) | `150 pps` | `masked` | Locked | **Safety-First IT/OT Boundary:** Level 0–2 PLC/SCADA/SIS subnets are **hard-blocked** in `outOfScope`. Tests Corporate IT & Zone 3.5 DMZ firewall drop rules (`:502`, `:102`, `:44818`, `:47808`). |
| **07** | [`tier3-fortune500-purple-team-canary-hardening.scope.json`](tier3-fortune500-purple-team-canary-hardening.scope.json) | **Tier 3** | **Fortune 500 / Global Enterprise** (2,500+ Staff) | `1000 pps` | `masked` *(`values` needs a named `disclosureApprovedBy`)* | Locked *(unlock after real sign-off; Dual Sign-Off Req)* | Full 12-domain Tier 1–3 assessment: 65k-port cryptographic/PQC verification + all 12 benign Purple-Team SIEM/EDR/ITDR/Cloud/AI canary checks. Excludes air-gapped DR cyber-vault. |
| **08** | [`tier3-regulated-gov-finance-pqc-certification.scope.json`](tier3-regulated-gov-finance-pqc-certification.scope.json) | **Tier 3** | **Digital Government / Finance / Healthcare** (NZISM, PCI-DSS 4.0, CNBV, HIPAA) | `350 pps` | `masked` | Locked *(unlock after real sign-off; Dual Sign-Off Req)* | High-assurance regulated enclave (readiness review, not accreditation): TLS 1.3 + NIST FIPS 203/204 Post-Quantum (`X25519MLKEM768`) verification, ADCS/PKI certificate auditing, printable operator-declared Tier-3 approval record. Excludes HSM management plane. |

> **Presets are inert templates.** Every preset ships with `authorizedBy: "REPLACE - ..."`, an empty
> `window`, an empty `changeWindowTicket`, Tier 3 locked (`enabled`, `socNotified` and
> `isolatedOrHardenedTargetConfirmed` all `false`) and `credentialDisclosure: "masked"`.
> `Test-Scope.ps1` rejects a preset until a human has filled in the real approver, the signed
> testing window and real targets. Nothing in a preset attests to anything.
> `inScopeDomains` match exactly: hosts inside a zone need an explicit `*.<domain>` entry, and every
> address they resolve to must lie inside `inScopeCidrs`/`inScopeHosts`. The example hostnames in
> `outOfScope` do not resolve, and an unresolvable out-of-scope name blocks **every** scan, so replace
> them with your real names (that resolve) or their IPv4 address(es) before running.

---

## 🛠️ How to Use a Scope Preset

### Option 1: Select Directly in the Web GUI (`easy-gui`)
1. Launch `.\easy-gui.bat` (Windows) or `./easy-gui.sh` (macOS/Linux).
2. Under **Scope Preset Template**, pick any of the 8 presets and click **Apply Preset to Workspace**.
3. Edit your target CIDRs, hosts, or domains and click **Launch Assessment**.

### Option 2: Pass `-ScopeTemplate` to `easy-run.ps1`
```powershell
# Apply a preset directly when running an engagement:
.\tools\easy-run.ps1 -EngagementDir .\engagement `
  -ScopeTemplate tier2-midmarket-hybrid-ad-and-vlan `
  -Tier 2 -AdminName "Lead Network Architect"
```

### Option 3: Manual Copy & Pre-Flight Validation
```powershell
# 1. Scaffold a new engagement workspace
.\tools\new-engagement.ps1 -Name "Q4 Hybrid Security Review" -EngagementDir .\engagement

# 2. Copy your chosen preset into engagement/scope.json
Copy-Item .\scopes\tier2-midmarket-hybrid-ad-and-vlan.scope.json .\engagement\scope.json -Force

# 3. Edit engagement/scope.json with your real CIDRs, domains, authorizedBy, and window, then validate:
.\tools\Test-Scope.ps1 -ScopePath .\engagement\scope.json
```

---

## 📖 Field-by-Field Reference (`scope.json`)

| Field | Required | Purpose & Enforcement Behavior |
|---|---|---|
| `engagement` | Yes | Human-readable engagement title rendered on the report masthead and the operator-declared Tier-3 approval record. |
| `authorizedBy` | **Mandatory** | Name and role of the executive/owner authorizing the engagement. `Test-Scope.ps1` fails if it is empty or still a template placeholder (`REPLACE`, `EXAMPLE`, `TODO`, `TBD`, `CHANGEME`); the guard refuses real runs in that case too. |
| `window.start` / `window.end` | **Mandatory** | ISO-8601 timestamps **with an explicit time zone offset** (`2026-08-01T18:00:00+12:00` or `...Z`), at most 31 days apart. Missing, zone-less or unparseable values fail closed: the guard refuses every command. Optional `window.blackouts: [{start, end, reason}]` (same format) are refused periods inside the window. |
| `stopFlagPath` | Yes | Path to the emergency kill-switch file (`./engagement/STOP`). Creating this file halts all active/queued tasks immediately. |
| `maxRatePps` | Yes | Packet-per-second ceiling passed to active network scanners (`150` for OT boundaries up to `1000` for enterprise LANs). Must be a positive integer; `>5000` is an error in `Test-Scope.ps1` and a denial in the guard. Tool rate flags above it are denied. |
| `inScopeCidrs` | Target* | Authorized IPv4 CIDR blocks (e.g., `10.20.10.0/24`) in canonical form (no leading zeros). Checked via exact bitwise containment. Broader than `/16` is an error unless `allowBroadRanges: true` (never broader than `/8`); public address space is an error unless `allowPublicTargets: true`. |
| `inScopeHosts` | Target* | Explicit authorized IPv4 addresses (canonical) or hostnames. *(At least one CIDR, Host, or Domain must be non-empty.)* |
| `inScopeDomains` | Target* | Authorized DNS names. `example.com` authorizes **that name only**; `*.example.com` authorizes its subdomains. A name is resolved before scanning (failure = refused), and **every IPv4 it resolves to must be inside `inScopeCidrs`/`inScopeHosts`**, so a CNAME to third-party SaaS/CDN infrastructure is refused. |
| `outOfScope` | Strongly Rec. | Explicit IPv4s, CIDRs, hostnames or `*.wildcard` names that are **always denied** — overrides `inScopeCidrs` even if contained inside a larger subnet. Out-of-scope hostnames are also excluded **by their resolved IPv4 addresses**; while one does not resolve the guard refuses **every** scan, even of unrelated in-scope targets (listing its IP as well does not lift this). If DNS is unreliable, remove the name and list its IPv4 address(es) instead. A malformed entry is an error. |
| `allowBroadRanges` / `allowPublicTargets` | Optional | Explicit, justified opt-ins for CIDRs broader than `/16` and for public address space. Leave unset unless the written authorization covers it. |
| IPv6 | n/a | Not supported by the guard's range math: IPv6 targets and tool IPv6 modes are refused (fail closed), and IPv6 scope entries are errors. |
| `prohibitedPatterns` | Optional | Additional regex patterns blocked in CLI tool arguments on top of the built-in DoS/destructive denylist. |
| `tier3Governance` | For Tier 3 | Must have `enabled: true`, `socNotified: true`, and non-empty `changeWindowTicket` before `Invoke-SafeScan.ps1` will even check `approvals.json` for dual Admin + CISO sign-offs. |
| `reporting.credentialDisclosure` | Yes | `"masked"` (default — zero plaintext secrets), `"values"` (aggregate weak password patterns not tied to user accounts; requires `disclosureApprovedBy`), or `"full"` (encrypted annex only). |
| `reporting.classification` | Yes | Document handling banner stamped across Markdown, HTML, and PDF deliverables (e.g., `IN CONFIDENCE`, `BOARD CONFIDENTIAL`). |
| `reporting.aiProcessing` | Recommended | AI synthesis consent. `allowed`: `"none"` (no AI at all, not even a local Ollama; the default in the regulated Tier-3 preset), `"local"` (loopback Ollama only; also the behaviour when the block is missing) or `"cloud"` (redacted cloud synthesis, only for the providers listed in `providers` (`anthropic`, `gemini`, `openai`) and only with a named `approvedBy`, plus the run-time third-party transfer acknowledgement). Enforced by `Invoke-AiSynthesis.ps1` and the GUI server; validated by `Test-Scope.ps1`. |

> **Scope is never widened automatically.** The GUI, the runner and environment grounding only *propose* new CIDRs/hosts (for example the detected local subnet or its `.1` gateway) in `engagement/scope-proposals.json`. A named human accepts or rejects each one in the GUI's **Pending scope proposals** panel or with `tools/Resolve-ScopeProposal.ps1`; an accepted proposal is applied to `scope.json` after a timestamped `.bak` is written.

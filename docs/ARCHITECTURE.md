<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek architecture, build and test guide

> **Audience:** contributors and maintainers who want to understand, build, run and test the
> Axoltek platform.

Contents: [1. What this is](#1-what-this-is) ·
[2. Architecture and data flow](#2-architecture-and-data-flow) ·
[3. Repository contents](#3-repository-contents) · [4. Build and run](#4-build-and-run) ·
[5. Code map](#5-code-map) · [6. The report engine](#6-the-report-engine) ·
[7. Credentialed depth, vulnerability data and framework evidence](#7-credentialed-depth-vulnerability-data-and-framework-evidence) ·
[8. Testing](#8-testing) · [9. Translations and generated assets](#9-translations-and-generated-assets) ·
[10. Axoltek device integration](#10-axoltek-device-integration) ·
[11. Legal posture (summary)](#11-legal-posture-summary) ·
[12. Troubleshooting and logs](#12-troubleshooting-and-logs) ·
[13. Known limitations and roadmap](#13-known-limitations-and-roadmap)

---

## 1. What this is

Axoltek is a **local-first security-posture and purple-team platform**. An operator runs a small web
GUI on `127.0.0.1`, scopes an authorized assessment, runs it at a chosen safety tier, and gets a
plain-language + technical report with a remediation plan. Everything runs on the operator's machine;
there is no SaaS backend and no telemetry.

Two things ship together:
- **The skills/plugins** (`plugins/`, surfaced via `.claude-plugin/marketplace.json`): the assessment
  methodology as Claude Code skills (network, identity, cloud, appsec, purple-team, architecture,
  resilience, reporting), gated by a scope/authorization + tiered rules-of-engagement model.
- **The platform** (`tools/`): the GUI (`tools/gui_server.py`), PowerShell runners
  (`tools/runner/`, `tools/easy-run.ps1`), and the `axoltek` Python package (report engine, intel
  correlation, credentialed collectors, vulnerability matching, framework evidence, discovery,
  remediation, compliance/PII, graph, detections, alerting, device bridge).

## 2. Architecture and data flow

### End-to-end assessment and reporting pipeline

```mermaid
flowchart TD
    Op["Operator"] --> GUI["Local GUI (tools/gui_server.py, 127.0.0.1, token + cookie auth)"]
    GUI -->|"writes scope.json (signed, human-only edits)"| Scope["Engagement Scope & Trust Files"]
    Scope --> Runner["Tiered Runner (tools/runner/run-engagement.ps1, easy-run.ps1)"]
    Runner -->|"Phases 1-4: scope-bounded probes via guard"| Evid["Findings, Evidence & Assets"]
    Runner -->|"Phase 5: credentialed collectors (Tier 2+, gated) + offline CVE/EOL/hardening match"| Evid
    Evid --> Report["Report Engine (axoltek.report, Jinja2 v2)"]
    Report -->|"build_report_model -> supersede -> gap views -> mask"| Out["Deliverables in engagement/report/ + Auditor Evidence Pack"]
```

### Safety and trust gate architecture

```mermaid
flowchart LR
    Req["Requested Action / Scan"] --> AUP["Acceptable-Use Gate"]
    AUP --> Stop["STOP / Kill-Switch Check"]
    Stop --> ScopeGate["Scope & Window Guard (Test-Scope / Broker)"]
    ScopeGate --> TierGate["Tier Gate (T1 auto / T2 operator / T3 dual-approver)"]
    TierGate --> SigGate["Ed25519 Signature & Key Ceremony Check"]
    SigGate --> Exec["Allowed Execution + Hash-Chained Evidence Log"]
```

### Adaptive Defence Swarm (Waves 0-5) and HITL approval flow

```mermaid
sequenceDiagram
    participant W as Watcher / Detectors
    participant C as Conductor & Roles (axoltek.swarm)
    participant Q as HITL Queue (swarm/queue.json)
    participant H1 as First Human Approver (GUI)
    participant AS as Alert Service (axoltek.alerting)
    participant H2 as Second Human Approver (Phone Link)

    W->>C: Trigger (alert, decoy trip, tempo, spend)
    C->>Q: Draft proposal / response package (files only)
    Q->>H1: Review card in 03 · Defence Console
    H1->>Q: Approve (Tier 2 local or Tier 3 step 1)
    alt Tier 3 (two-person required)
        Q->>AS: Mint single-use SHA-256 cosign link
        AS->>H2: Send minimal-content link (ntfy / SMTP / webhook)
        H2->>AS: Open link & submit registered full name
        AS->>Q: Record second-person confirmation
    end
    Q-->>H1: Release containment package (human-executed) or queue local attended apply
```

### Live war room (Milestone 3, Waves D + E)

A warning-check finding that matches a fixed playbook becomes a containment plan and a decision card in the
incident's war room (`axoltek.swarm.warroom`: a hash-chained record per incident in the engagement folder,
`<engagement>/swarm/incidents/<INC>/thread.jsonl`, with its head in `<engagement>/swarm/incidents/warroom-index.json`,
the card versions in `<engagement>/swarm/incidents/<INC>/cards/` and an anchor in the audit log; `data/warroom/` holds
only the shipped card templates, schemas and asset catalogue). The desktop GUI and the
phone page draw the same card with the same local script (`tools/axoltek/warroom_ui/`: no CDN, a per-page CSP
nonce, untrusted text only through `textContent`). Every live step still needs two different people on two
different enrolled devices; the AI helper can explain and answer questions but never approves or runs anything.

```mermaid
sequenceDiagram
    participant D as Warning checks (detectors)
    participant WR as War room record (swarm.warroom)
    participant G as Desktop GUI (Defence tab)
    participant A as Approver A (at the computer)
    participant AS as Alert service (phone page)
    participant B as Approver B (own enrolled phone)
    participant AI as AI helper (explains only)

    D->>WR: Finding + matching playbook plan = decision card
    WR-->>G: Live updates (server-sent events, resumable)
    G->>A: Card: time left first, everyday comparison, risks, undo
    A->>G: Go + code from A's own phone
    G->>WR: First approval (device-bound)
    A->>G: Send war-room link to a phone
    G->>AS: Link goes to B's own channel only (never shown on the desktop)
    AS->>B: Same card, phone layout (Now / Talk / Timeline)
    B->>AS: Go + code from B's own phone
    AS->>WR: Second approval (other person, other device)
    AI-->>WR: Explanations and answers marked "may be wrong"
    A->>G: Run approved plan (asks first)
    G->>WR: Run with checks before and after; undo is a new two-person plan
    A->>G: Close war room (typed name + tick box; record kept)
```

Key invariants (enforced in code and documented in `CONTRIBUTING.md`, `SECURITY.md`):
- **Authorization first** — no active testing without a signed scope; scope never self-widens.
  Signed-in (credentialed) collection also needs the `authorization` record in `scope.json`.
- **Tiered safety** — Tier 1 read-only/autonomous; Tier 2 intrusive needs approval; Tier 3 needs two
  named approvers; DoS/destructive/exfiltration are Prohibited at every tier. Credentialed collectors
  are read-only but run at Tier 2 or 3 only, because they sign in to targets.
- **Untrusted data** — scan output, collector output, downloaded feeds and AI text are data, never
  instructions.
- **Local & private** — no telemetry, **zero CDN / no remote fonts** (system font stack only),
  ephemeral credentials (passed via process environment or stdin, never argv or disk), AES-GCM-256 at rest.
  The only downloads are the ones the operator starts (tools, models, intel and vulnerability feeds).

## 3. Repository contents

**In this repository:** `tools/`, `plugins/`, `docs/` (including the device user tutorial in
`docs/axoltek-tutorial/`), `examples/sample-engagement/` (synthetic), `scopes/`, `data/` (catalogues,
policies, hardening rules, control catalogues and a small attributed intel seed), `.claude-plugin/`,
`.github/`, the legal set (`LICENSE`, `NOTICE`, `TRADEMARKS.md`, `DISCLAIMER.md`, `CLA.md`,
`THIRD-PARTY-NOTICES.md`), `README.md`, `QUICKSTART.md` and `INSTALL.md`.

**Never committed (see `.gitignore`):** live engagement data (`engagement/`), the downloaded feed
caches under `data/intel-cache/` (`nvd/`, `advisories/`, `kev-history/`, `msrc/`, `osv/`, `eol/`; the
small attributed seed files and `manifest.json` beside them do ship), vendored binaries
(`Utilities/`), local tool state and caches, and build output (`artifacts/`, `dist/`, `build/`).

**Not part of this repository:** the Axoltek handheld device firmware (see
[section 10](#10-axoltek-device-integration)).

## 4. Build and run

Requirements: Windows (primary) or Linux/macOS; **PowerShell 7+** (`pwsh`); **Python 3.11+** (CI tests 3.11, 3.12 and
3.13; the report engine is not supported below 3.11) with
`jinja2`, `jsonschema`, `cryptography` (hash-locked in `tools/axoltek/requirements.txt`). You do not have to
install those yourself or pick the "right" Python: the launchers do it (see *Self-healing Python*, below). Scanning
tools (nmap, nuclei, …) are installed on demand from the GUI's Security Tools card. The Linux
credentialed collector uses the system OpenSSH client (8.0 or later); Axoltek adds no SSH library.

```bash
# Launch the GUI (opens http://127.0.0.1:<port> with a single-use token)
pwsh tools/easy-run.ps1 -Gui      # or ./easy-gui.sh on Linux/macOS
```

**Get-running paths (fewest steps first):**
1. **Native installer (best):** double-click `Axoltek-Setup-<ver>.exe`. It bundles a private, SHA-verified
   Python runtime, so **no separate Python install is needed**; the shortcut launches the GUI directly.
   Built per-OS from `tools/packaging/` (Windows `.exe` via Inno Setup, Linux `.deb`, macOS `.pkg`) — see
   `tools/packaging/README.md`. These are release-time artifacts and must be built (and, for Windows,
   Authenticode-signed to avoid SmartScreen) on each target OS; they are **not** checked in.
2. **From source, double-click `easy-gui.bat`** (or `easy-gui.ps1` / `easy-gui.sh`): it first runs
   `tools/ensure-python-env.ps1` (*Self-healing Python*, below), so the report engine works whichever Python the
   machine has. Only if that finds nothing does the older discovery run: it detects Python 3.8+, and if none is
   found **and winget is present, it offers to install Python automatically**
   (`winget install Python.Python.3.12`), then launches. The GUI's own module imports are pure stdlib, so it
   starts on a bare interpreter; the report engine's extra deps (`jinja2`, `cryptography`, `jsonschema`) load
   lazily when a report is built, and the fallback path may therefore start a GUI that cannot build a report.
3. **First-run wizard:** on an unconfigured machine the GUI opens the Setup Wizard once (after the welcome
   tutorial, gated by `localStorage`), which profiles hardware, discovers providers, lets the operator pick a
   **jurisdiction policy**, and installs Ollama + pulls the recommended models and scanning tools.

The Axoltek device firmware is not part of any installer (see [section 10](#10-axoltek-device-integration)).

**Self-healing Python (`tools/ensure-python-env.ps1`).** A machine can have a Python that is too old, too new
(a pre-release the dependencies are not tested on), or simply without the report packages; a scan that crashes
at the report step after hours of work is the worst place to find that out. The script prints the path of one
verified interpreter on stdout (messages go to stderr; exit 0 = usable, 1 = nothing usable) and tries, in order:
an activated virtual environment, `<repo>/.venv`, `<repo>/.venv-axoltek`, then any Python on the machine that
is 3.11+ and already imports `jinja2`, `jsonschema` and `cryptography`. If none qualifies it **builds
`<repo>/.venv-axoltek`** from, in order of preference: a Python 3.13/3.12/3.11 found on the machine (the tested
range), a Python 3.13 downloaded by `uv` (no admin rights, nothing system-wide), then a newer Python as a last
resort; the packages are installed with `pip install --require-hashes` and never unpinned or unhashed. A failed
build removes its half-built folder (the script deletes only `.venv-axoltek`, nothing else) and tries the next
option; `-NoCreate` looks without building or touching the network. `easy-gui.*`, `tools/easy-run.ps1` and
`tools/build-report.ps1` call it and put the result first on `PATH`, and `gui_server.py` does the same for
the scripts it starts, because the runner calls a bare `python`. `build-report.ps1` also shows the full
Python traceback when rendering fails (Windows PowerShell 5.1 would otherwise reduce it to its first line).
`tools/axoltek/tests/test_python_env_bootstrap.py` covers the lookup, the clean failure, the build from a
package-free Python, the refusal of a tampered hash, and the report in every shipped language.

### Jurisdiction-gated model download (bootstrap)
`/api/bootstrap/pull` enforces the selected jurisdiction/security policy **server-side** before any
Ollama registry download, via `axoltek.router.policy.can_pull_model` (the GUI only *offers* compliant
models, but the download is re-checked so the policy holds even if the client is bypassed):
- **Air-gapped / zero-egress** (`allowModelPull: false` in `data/model-policy-profiles.json`) refuses
  **all** pulls — weights must be imported offline.
- **Five-Eyes / EU** refuse PRC-origin models (DeepSeek, Qwen) and, failing safe, any model not in the
  vetted `data/model-catalog.json`.
- **Unrestricted** permits any valid model id.
Covered by `tools/axoltek/tests/test_model_pull_policy.py`.

## 5. Code map

### Entry points

| Entry point | What it starts | Notes |
|---|---|---|
| `easy-gui.bat` / `easy-gui.sh` / `easy-gui.ps1` (root) | The GUI (`tools/gui_server.py`) | Double-click launchers; offer to install Python on Windows. |
| `easy-run.bat` / `easy-run.sh` (root) | `tools/easy-run.ps1` (or the GUI with `--gui`) | Command-line assessment run. |
| `tools/easy-run.bat` / `tools/easy-run.sh` | `tools/easy-run.ps1` | Older copies of the root launchers, kept so existing shortcuts work. New docs should point at the root launchers. |
| `tools/easy-run.ps1` | The whole guided run: AUP check, prerequisites, `runner/run-engagement.ps1`, report | `-NonInteractive` is the headless mode used by the GUI and by generated schedules. `-Gui` starts the GUI. Passes `-CredentialedScan` only on a Tier 2 or 3 run that executes. |
| `tools/runner/run-engagement.ps1` | The tiered, scope-guarded runner | Enforces scope, tiers, approvals and signatures. `-RematchOnly` re-runs only the offline matching steps and the report (no target contact). Has no acceptable-use check of its own (see [section 13](#13-known-limitations-and-roadmap)). |
| `tools/build-report.ps1`, `python -m axoltek.report.cli` | Report v2 for an engagement folder | `python -m axoltek.report.cli auditor-pack` builds the auditor evidence pack. |
| `tools/Update-Utilities.ps1` | Tool, template and intel updates | `-UpdateCveFeed` (NVD), `-UpdateVulnContent` (MSRC, OSV, end-of-life data through `axoltek.intel.vuln_content_sync`). |
| `tools/aggregator/Invoke-Aggregator.ps1`, `python -m axoltek.distributed.aggregate` | Distributed merge of collector bundles | See `docs/DISTRIBUTED-SCANNING-DESIGN.md`. |
| `python -m axoltek.distributed.demo [<workdir>]` | Offline two-collector demo: signs two synthetic bundles, tampers a third, aggregates. The work folder (default `./_distributed-demo`) is deleted and re-created on each run | No scanning; smoke-tested in `test_dead_code_review.py`. |
| `tools/Invoke-RetentionEnforcement.ps1` | Retention check of engagement folders (`axoltek.compliance.retention`) | Dry run by default; `-DryRun:$false` deletes raw captures. Needs `uv`. Smoke-tested (dry run). |
| `python -m axoltek.<package>` | Package CLIs (`alerting`, `dbpriv`, `deception`, `egress`, `remediation`, `replay`, `response`, `swarm`, `trust.keys`, `profiles`) and module CLIs (`intel.vuln_content_sync`, `intel.feed_fetch`, `intel.host_vuln_match`, `intel.eol`, `patch.hardening_rules`, `patch.remote_patch`, `patch.linux_ssh`, `governance.suggest_mappings`, `report.auditor_pack`, `cloud.ct_portals`, `distributed.demo`) | Each prints its own `--help`. `python -m axoltek.remediation tickets` writes review-only change tickets to files; `python -m axoltek.swarm apply --attended` executes approved local catalogue steps while the owner is present. |
| `tools/Export-PublicRelease.ps1` | Release leak gate and public export | `-AuditOnly` must report zero blocking leaks; CI runs it. |

### `tools/gui_server.py` section map

One module (about 26,000 lines) holds the HTTP server, the API routes and the single-page dashboard
(three workspace tabs: **01 · Assessment platform**, **02 · Wireless & physical security**, and
**03 · Defence console**, plus the interactive "Where do I start?" goal cards and Credentialed Wizard).
The sections below are in file order. Find each by searching for the symbol (`def <name>`,
`class <name>` or the route string `"/api/..."`); line numbers are not given because they move with
every change.

| Section | Find it by | Security-critical |
|---|---|---|
| Imports, approver helpers, per-user state folder, launch token and session cookie, instance lock, HITL queue | `user_state_dir`, `issue_launch_token`, `redeem_launch_token`, `instance_proof`, `sweep_expired_hitl`, `record_pending_hitl_on_shutdown` | Yes: launch token |
| Console log ring buffer, log file, maintenance job runner | `append_log`, `enable_gui_log_file`, `debug_exc`, `run_maintenance_job` | |
| Tool discovery, provider detection, install plans and guides | `detect_tool_info`, `resolve_install_plan`, `build_tool_guide`, `build_tools_catalog`, `finish_install_job` | Yes: install channels |
| Cloud-sync check, engagement list and status, process tree | `cloud_sync_provider`, `record_cloud_sync_override`, `get_engagement_status`, `kill_tree` | |
| Shutdown (GUI exit stops the run and restores `scope.json`) | `shutdown_cleanup` | Yes |
| Environment grounding, run summaries, scope proposals and their cross-process lock, scope hydration | `run_environment_grounding`, `build_run_summary`, `InterProcessFileLock`, `scope_proposals_lock`, `append_scope_proposal`, `hydrate_scope_file`, `restore_scope_file` | Yes: scope never self-widens; `credentialedScope` is cleaned of secrets |
| The assessment worker | `execute_runner_thread` (also sets and later removes the one-run credential variables) | Yes |
| AI-adversary defence helpers | `aad_*` | Approvals |
| Device input validators | `DeviceInputError`, `_dv_*` | Yes: every device parameter is validated here |
| RF transmit gate and activity log | `RF_TRANSMIT_SUBMENUS`, `rf_transmit_kind`, `rf_transmit_gate`, `log_rf_transmit` | Yes (radio law, `docs/LEGAL.md` section 3) |
| Acceptable-use gate | `AUP_POLICY_VERSION` (from `tools/aup-policy.json`), `AUP_GATED_POST_PATHS`, `aup_gate_refusal`, `record_aup_ack` | Yes |
| Device guide, device and alerting helpers (legal notice constants come from `axoltek/legal.py`) | `render_device_guide`, `run_device_feature`, `alerting_gui_status`, `alerting_link_device` | |
| Request guard (Host, Origin, token and cookie checks) | `OrchestratorHandler._guard` | Yes |
| GET routes (`elif url.path == ...` chain) | `OrchestratorHandler._do_get` | |
| POST routes, including `/api/run-assessment`, `/api/apply-authorization`, `/api/stop`, `/api/trust/init-keys`, `/api/rf/command` | `OrchestratorHandler._do_post` | Yes |
| The dashboard HTML, CSS and JavaScript as one Python string, with `__PLACEHOLDER__` substitution (nonce, token, LCD menus, i18n catalog) | `OrchestratorHandler.serve_html_dashboard` | CSP nonce |
| Instance discovery and start-up (signal handlers, shutdown hook) | `GuiServer`, `find_running_instance`, `write_instance_lock`, `main` | |

### `tools/axoltek` packages

**Wired** means used by the GUI, the runners or another package. **CLI** means it has a
`python -m` entry point. **Library only** means nothing in the product calls it yet: it is tested,
but treat it as experimental.

| Status | Packages and modules |
|---|---|
| Wired | `agent`, `alerting`, `bootstrap`, `compromise`, `deception`, `discovery`, `drift`, `gate`, `graph`, `guard`, `home`, `intel`, `ownership`, `patch`, `remediation`, `report`, `response`, `rf`, `router`, `swarm`, `trust`, `aiconfig`, `cloud`, `compliance`, `detections`, `distributed`, `governance`, `lifecycle`, `llm`, `safety`, `i18n`, `legal` |
| CLI | `alerting`, `dbpriv`, `deception`, `egress`, `remediation`, `replay`, `response`, `swarm`, `trust.keys`, `profiles`, plus the module CLIs listed under entry points |
| Library only (experimental) | `compromise/llm_spend.py`, `compromise/post_patch_hunt.py`, `detections/scanner_fingerprint.py`, `detections/tarpit.py`, `home/climate_frames.py`, `home/region.py` |
| Hardware harnesses (need the device; never run in CI) | `rf/acceptance_v29.py`, `rf/tutorial_shots.py` |
| Assets | `tutorial/` (tutorial images), `locales/` (translations and their `_meta/` review files) |

Dead-code review outcome (2026-12-04): every item was kept. `cloud/ct_portals.py` gained an
offline CLI (`--ct-export` reads a saved CT export; no network) and `remediation/tickets.py` the
`python -m axoltek.remediation tickets` subcommand (writes files only). `home/region.py` stays
library only: no product code imports it; it is the host-side model of the device's region gate
and band list, exercised by the home and device tests, and listed in `axoltek.home.__all__`.
`tools/easy-run.bat` stays as the older launcher copy (see the entry points above). Smoke tests
for `distributed/demo.py`, `tools/aggregator/Invoke-Aggregator.ps1` and
`tools/Invoke-RetentionEnforcement.ps1` are in `tools/axoltek/tests/test_dead_code_review.py`.

### Credentialed depth, vulnerability data and framework evidence modules

The binding interfaces for these modules are in
[`docs/CREDENTIALED-DEPTH-DESIGN.md`](CREDENTIALED-DEPTH-DESIGN.md) (the contract); the column on the
right names its section. Change an interface there in the same pull request.

| Module | What it does | Contract |
|---|---|---|
| `safety/cred_gate.py` | `CredentialGate`: the one gate every credentialed collector passes before any contact (tier, STOP, scope, authorization record, window, retention, exclusions, SSH pins), and again before each host and command. `sudo_enabled` is the sudo double opt-in. | 2.1, 5.1 |
| `safety/authorization.py` | Validates the `authorization` record in `scope.json` (who approved signed-in access, on what basis, until when) and anchors its hash in the evidence chain. | 2.2, 3.1.2, 5.2 |
| `guard/evidence.py` | Hash-chained evidence manifest writer (`append_evidence_manifest`, `write_anchored`); moved out of `guard/broker.py`. | 2.3 |
| `guard/check_results.py` | Recorded check results (`evidence/check-results.jsonl` plus sealed per-run snapshots), the positive evidence the gap views use. | 2.4, 3.8 |
| `patch/collector_evidence.py` | `CommandRecorder`: bounded raw output per command, `commands.jsonl`, secret check before any write. | 2.5, 3.7 |
| `patch/win_inventory.py` | Constant read-only WinRM probe scripts and strict parsers for software inventory and configuration. | 2.6, 3.2, 3.4.2 |
| `patch/remote_patch.py` (changed) | Windows credentialed collector over WinRM: patch level, inventory, configuration. Password to the PowerShell child on stdin only. | 2.7, 5.3, 5.7 |
| `patch/ssh_exec.py` | Hardened wrapper around the system OpenSSH client: fixed argv, minimal environment, error classes, scan-key helpers. | 2.8, 5.4 |
| `patch/ssh_hostkeys.py` | Host-key trust: keyscan, operator approval (`approve_pins`), hash-anchored pins, changed-key detection, distributed pin binding. | 2.9, 3.5 |
| `patch/linux_commands.py` | The constant Linux command allow-list (including the sudo subset) and its output parsers. | 2.10, 5.6 |
| `patch/linux_ssh.py` | Linux credentialed collector: runs only allow-listed commands, writes inventory and configuration assets. | 2.11 |
| `patch/hardening_rules.py` | Declarative hardening rules (`data/hardening/*.json`) over collected configuration → `F-HARDEN-*` findings. | 2.12, 3.9 |
| `intel/evr.py` | Package-manager-aware version comparison (dpkg, rpm, apk, Windows builds). | 2.13 |
| `intel/feed_fetch.py` | Safe downloader and validators for runtime feeds (allow-listed HTTPS hosts, size caps, atomic replace). | 2.14, 5.8 |
| `intel/msrc.py` | Microsoft Security Response Center data: sync, compact index, Windows build matching. | 2.15 |
| `intel/osv.py` | OSV.dev distribution advisories: bulk sync, release-filtered index, range evaluation. | 2.16 |
| `intel/eol.py` | End-of-life checks from endoflife.date → `F-EOL-*` findings. | 2.17 |
| `intel/host_vuln_match.py` | Credentialed inventory → per-host CVE status (`assets/host-vuln-status.json`) and `F-VULN-CRED-*` findings; `rematch_engagement` for `-RematchOnly`. | 2.18, 3.6 |
| `intel/vuln_content_sync.py` | Downloads MSRC, OSV and end-of-life data (`-UpdateVulnContent`). | 2.19 |
| `report/supersede.py` | Confirmed credentialed results merge with or rule out earlier "potential" banner matches inside `build_report_model`. | 2.20, 6 |
| `governance/gap_view.py` | Per-framework gap views with the honesty rules (what was observed, never "compliant"). | 2.21, 3.13, 7 |
| `governance/suggest_mappings.py` | Maintainer tool: candidate check-to-control mappings through the NIST CSF 2.0 hub. | 2.22 |
| `report/auditor_pack.py` (v2) | Auditor evidence pack `axoltek.auditor-pack/2`: control evidence matrix, readiness sheets, evidence verification, chain of custody, optional signature. | 2.23, 3.14 |
| `distributed/scope_split.py`, `distributed/aggregate.py` (changed) | Pin distribution to collector slices and central matching after aggregation. | `docs/DISTRIBUTED-SCANNING-DESIGN.md` sections 3.3 and 6.4; contract 10 item 1, 8 |

GUI: the **Credentialed Wizard** (`cw-step-1` through `cw-step-5` and `cw-results` in `tools/gui_server.py`)
covers Windows domain (WinRM), Windows workgroup, Linux SSH, host-key pin approval, vulnerability
content sync, and framework gap views directly in the dashboard, alongside the runner and module CLIs above.

### Adaptive Defence Swarm (`tools/axoltek/swarm/`, Waves 0-5)

The adaptive defence swarm (49 Python modules, design in
[`docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md`](DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md)) coordinates
rule-based and optional local-AI (Ollama) defensive roles under strict safety gates:

- **Safety & orchestration:** `orchestrator.py` (Conductor), `warden.py` (STOP/halt enforcement),
  `os_sandbox.py`, `scope_gate.py`, `head_anchor.py` (hash-chained audit log), `runlock.py`.
- **Roles:** `watcher.py` / `watch.py` (continuous log/trigger watch), `pathfinder.py` (attack-path
  analysis), `hardener_exec.py` (remediation catalogue proposals & update-ring checks),
  `decoy_keeper.py` (honeytokens), `responder.py` (drafts human-executed containment packages in
  `swarm/response/RSP-*/`).
- **Approvals & execution:** `hitl_queue.py` (GUI approval queue in the **03 · Defence console** tab),
  `cosign.py` (second-person phone link via `axoltek.alerting` for Tier-3 cards), and `execution.py`
  (`python -m axoltek.swarm apply --attended` for local-host catalogue steps; `CONTAINMENT` and
  `DECOY-DEPLOY` packages release files for human execution only).

### Engagement folder: who writes and who reads each file

These files pass between PowerShell and Python. Machine-readable JSON schemas for `scope.json` and
finding front-matter records are in [`data/scope.schema.json`](../data/scope.schema.json) and
[`data/findings.schema.json`](../data/findings.schema.json) (wiring automatic runtime validation in
`Test-Scope.ps1` and the Python loader remains on the roadmap; see [section 13](#13-known-limitations-and-roadmap)).
The credentialed files have their schemas in the contract, section 3.

| File | Written by | Read by |
|---|---|---|
| `scope.json` | A human; `/api/apply-scope`; `/api/apply-authorization`; `new-engagement.ps1`; `Invoke-EnvironmentGrounding.ps1 -ApplyToScope` (only when none exists); the GUI's temporary hydration (restored after the run, never for a signed scope) | `Test-Scope.ps1`, `run-engagement.ps1`, `axoltek.guard`, `axoltek.safety`, the report model |
| `scope.json.sig`, `approvals.json.sig`, `operator.pub` | `python -m axoltek.trust.keys`, `/api/trust/init-keys` | `run-engagement.ps1` (`verify-engagement`), `/api/trust/status` |
| `approvals.json` | A human; GUI approval routes | `run-engagement.ps1`, `axoltek.agent`, `axoltek.response`, `axoltek.remediation` |
| `scope-proposals.json` (+ `.lock`) | GUI, runner, grounding (PENDING only) | GUI decide route, `Resolve-ScopeProposal.ps1` (the only places a status changes) |
| `findings/*.md` | `ConvertTo-Findings.ps1`, the runner, device capture findings, and the Phase 5 writers (`F-PATCH-REMOTE-*`, `F-VULN-*`, `F-VULN-CRED-*`, `F-EOL-*`, `F-HARDEN-*`; each deletes only its own pattern) | `axoltek.report.model` |
| `assets/*.json` (inventory, posture files) | Runner phases, discovery and posture collectors | Report model, intel correlation |
| `assets/software-inventory.json`, `assets/host-config.json`, `assets/remote-patch-results.json` | `patch/remote_patch.py`, `patch/linux_ssh.py` | `intel/host_vuln_match.py`, `intel/eol.py`, `patch/hardening_rules.py`, `report/supersede.py` |
| `assets/host-vuln-status.json` | `intel/host_vuln_match.py` | `report/supersede.py` |
| `credentialed/ssh-host-keys.json` | `patch/ssh_hostkeys.approve_pins` (operator approval) or `distributed/scope_split.write_slices` (collector slices) | `safety/cred_gate.py`, `patch/linux_ssh.py` |
| `evidence/credentialed/<run_id>/` (`commands.jsonl`, raw outputs, `authorization-record.json`, run-private `known_hosts`) | `patch/collector_evidence.CommandRecorder`, `CredentialGate.anchor` | Auditor pack, chain verification |
| `evidence/check-results.jsonl` (+ `evidence/check-results/` per-run snapshots) | `guard/check_results.py` (collectors and matchers) | `governance/gap_view.py`, auditor pack |
| `state.json`, `activity-log.md` | `run-engagement.ps1`, `new-engagement.ps1` | GUI run summary |
| `evidence-manifest.jsonl` | Runner (under a mutex), collectors (`guard/evidence.py`) | Auditor pack, chain verification, retention |
| `ai-decisions.jsonl` | `axoltek.agent.loop`, GUI HITL routes | Auditor review |
| `swarm/` (`queue.json`, `cosign.json`, `response-index.json`, `response/RSP-*/`, `watch-state.json`) | `axoltek.swarm` (`hitl_queue`, `cosign`, `responder`, `watch`) | GUI **03 · Defence console**, `axoltek.alerting`, `axoltek.swarm.consumer` |
| `lifecycle/triage.json` | `lifecycle/store.py` (from the report model) | Report model |
| `STOP` | GUI Emergency Stop, GUI exit during a run, operator | Runner (exit 3), GUI, `CredentialGate.check` |
| `report/` | Report engine | People (see the masking note in [section 6](#6-the-report-engine)) |

**Lock contract for `scope-proposals.json`:** every writer takes the exclusive lock file
`scope-proposals.json.lock` (created with exclusive-create; a lock older than 60 seconds is
treated as stale). If the lock cannot be taken within about 10 seconds, writers **fail closed**:
the GUI answers HTTP 503, the runner and grounding record no proposal, and
`Resolve-ScopeProposal.ps1` stops with an error. The three lock helpers (Python, runner,
grounding) implement the same contract separately; see [section 13](#13-known-limitations-and-roadmap).

## 6. The report engine

The report engine is **Report v2** (Python/Jinja2, `axoltek.report`): externalized templates,
multi-language output, and credential masking. `tools/build-report.ps1` is a thin wrapper that prefers
the local Python interpreter and falls back to `uv run` if the runtime deps are not importable. The
legacy v1 PowerShell engine has been removed; v2 covers masking, Tier-2 validation rendering
and the excluded-synthetic note. Regression coverage: `tools/tests/Test-ReportHarness.ps1`
(injection, masking and demo-data checks; see `tools/tests/README.md`).

- **Credential masking (`axoltek.report.mask`, DOM-21):** unless `reporting.credentialDisclosure` is
  `full`, account names → `ACCT-nn`, Wi-Fi SSIDs → `SSID-nn`, hostnames → `HOST-nn` in both outputs;
  the token map is written to `assets/report-mask-map.json` (assessor side, **never** in `report/`).
  Masked (safe to hand over): `posture-report.html/.md`, `remediation-report.html`, the
  `variant-*` reports, `posture-delta.html` and the `report-model.json` copy inside
  `auditor-evidence-pack.zip`. **Not masked (assessor-only machine data):** `report/report-model.json`,
  `report/posture-delta.json` and `report/ai-sections.json`. These hold the clear identities the
  drift comparator and aggregator need. Do not zip or send the whole `report/` folder; share the
  rendered files or the auditor pack instead.

- **Order inside `build_report_model`:** parse findings, drop synthetic records outside demo mode,
  `report.supersede.apply_supersede` (merge, rule out or mark unresolved), KEV/EPSS enrichment and
  sort, lifecycle update, then `governance.gap_view.build_gap_views` for the frameworks selected in
  `scope.json` `reporting.frameworks` (contract section 6.1).

- **Branded, interactive deliverable:** the HTML posture report is **Axoltek-branded**
  (logo via `renderer._load_logo_data_uri()` reading `tools/assets/axoltek-logo-b64.txt`), has a
  **dark/light toggle** (CSS vars + `@media (prefers-color-scheme)` auto + `:root[data-theme]`) and a
  **print-optimized light theme** for Save-as-PDF, and is split into **Executive / Technical tabs**.
  Executive: plain-language summary, **network topology + draw.io export** (reads
  `<engagement>/report/topology.drawio.xml`), the **8-axis maturity radar**
  (`axoltek.report.charts.build_maturity_radar_svg`), and a **compliance alignment table**
  (`axoltek.report.compliance_map`, ISO 27001 / SOC 2 / HIPAA / NZISM / NIST CSF — an *alignment
  indicator, not a certification*). Technical: full findings (with confidence badges for potential,
  likely and confirmed credentialed results, the per-host patch table and the ruled-out appendix), the
  **accurate Natural Earth call-home map** (`axoltek.report.map` + `_worldgeo.py`, incl. island
  nations), the **attack-surface graph** (`axoltek.graph.renderer` — all nodes shown, none
  dropped/overlapping, click-to-highlight), Detection-as-Code, hardening scripts and the
  crypto-evidence manifest. The **remediation report** and **Tier-3 certificate** carry the same
  branding + auto dark/light + print. All report JS lives in the single CSP-hashed `<script>` (hash
  re-derived at render); report chrome is translated into all 10 languages and follows the run language.

- **Auditor evidence pack v2** (`report/auditor_pack.py`, `python -m axoltek.report.cli auditor-pack`):
  `--frameworks`, `--include-evidence`, `--include-authorization-doc`, `--sign`, `--passphrase-stdin`.
  The pack is masked by default and is still confidential client data (see `docs/THREAT-MODEL.md`).

## 7. Credentialed depth, vulnerability data and framework evidence

This section is a short tour; the contract in
[`docs/CREDENTIALED-DEPTH-DESIGN.md`](CREDENTIALED-DEPTH-DESIGN.md) is the reference.

- **Collect (runner Phase 5, Tier 2+, target contact).** `run-engagement.ps1` starts
  `axoltek.patch.remote_patch` (Windows, WinRM) and `axoltek.patch.linux_ssh` (Linux, system OpenSSH)
  only with `-CredentialedScan` **and** the one-run credential variables
  (`docs/CONFIGURATION.md`). Each collector passes `CredentialGate.preflight()` before any contact and
  `check()` before each host and command, and records every remote command through
  `CommandRecorder`. Windows probes are constant scripts; Linux commands come only from the
  allow-list in `patch/linux_commands.py`; `sudo -n` commands need the scope flag **and**
  `AXOLTEK_SSH_SUDO=1`.
- **Feeds (operator-started download, no target contact).** `vuln_content_sync` fetches MSRC, OSV
  and endoflife.date data through `feed_fetch` into `data/intel-cache/`, with licence and freshness
  recorded in `data/intel-cache/manifest.json`. Matching works offline from the cache; a stale or
  missing cache produces "no data" notes, never a "patched" claim.
- **Match (offline).** `vuln_correlate` → `host_vuln_match` → `eol` → `hardening_rules`, in that order,
  every executed run. `run-engagement.ps1 -RematchOnly` runs just these steps and the report against an
  existing engagement (for example after downloading newer feeds), and reads no credentials.
- **Report.** `supersede` lets confirmed credentialed results replace or rule out "potential"
  version-banner matches; `gap_view` turns findings and recorded check results into per-framework
  gap views; the auditor pack bundles them with evidence verification.
- **Distributed.** Collector slices receive only their own hosts' SSH pins, and the aggregator runs
  the matching steps centrally (`docs/DISTRIBUTED-SCANNING-DESIGN.md`).

## 8. Testing

Run everything from the repository root. `pyproject.toml` holds the pytest settings
(`pythonpath = tools`, `testpaths = tools/axoltek/tests`), so no `PYTHONPATH` is needed.

```bash
# Python suite (pytest) against the hash-locked dependency set (uv builds the env from the lock file)
uv run --no-project --with-requirements tools/axoltek/requirements.txt python -m pytest -q
# Report regression harness (PowerShell; renders the sample engagement, checks injection + masking)
pwsh tools/tests/Test-ReportHarness.ps1
# Everything CI runs (13 phases: syntax, pytest, guard harnesses, report harness, GUI contrast, E2E, validators)
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1
```

The hash lock is compiled with `--python-version 3.10 --universal`, so it also resolves for older
interpreters; the supported floor is still Python 3.11, and CI tests 3.11, 3.12 and 3.13. Newer interpreters
are not blocked: the bootstrap accepts one whose packages install and import, but prefers the tested range.

Tests use synthetic fixtures only (RFC 5737 / RFC 1918 example addresses, `example.invalid` names).
Credentialed collectors are tested with injected executors (`executor=`, `runner=`, `opener=`): no
production code path, flag or variable selects simulated hosts (contract section 5.9).
`tools/axoltek/tests/test_configuration_doc.py` keeps `docs/CONFIGURATION.md` in step with every
`AXOLTEK_*` name in the code.

Tests that need the device firmware source are not in this repository; every test here runs without
the device or its firmware. Tests that need symlinks or `git` skip cleanly when those are unavailable.

### Release hygiene gate

`tools/Export-PublicRelease.ps1` scans exactly the set of files that would be published and blocks on
personal or account traces (user-directory paths, private keys, API keys) and on any pattern in the
maintainer's private, git-ignored deny-list. Run it before publishing a fork or release:

```bash
pwsh tools/Export-PublicRelease.ps1 -AuditOnly      # must report "Zero blocking leaks"
pwsh tools/Export-PublicRelease.ps1 -Force          # writes a clean preview tree
```

## 9. Translations and generated assets

- **Catalog and locale files.** Every user-facing string is a key in `CATALOG` in
  `tools/axoltek/i18n.py` (English). The 9 other languages are `tools/axoltek/locales/<lang>.json`;
  untranslated keys fall back to English at run time via `load_catalog`. Every GUI help slot needs
  `help.<id>.title`, `.what`, `.when`, `.safe` and `.skip`.
- **Translation metadata (`tools/axoltek/locales/_meta/`):**
  - `_known_gaps.json` lists today's translation debt per language, key and check (`missing`,
    `identical`, `placeholders`, `html`, `dnt`). A new key is added to `CATALOG` and recorded here as
    `missing` for all 9 languages until it is translated. The file may only shrink: an entry that is
    no longer a gap fails the test.
  - `_glossary.json` holds do-not-translate terms; `_identical_ok.json` justifies values that are
    meant to stay identical to English.
  - `REVIEW-STATUS.json` records the human-review state per language (`machine`, `reviewed`,
    `native`) and keys a reviewer flagged.
- **Workflow.** New English strings go into `CATALOG` first. Translations are produced in a separate
  translation pass by AI agents working from the glossary, then marked `machine` in
  `REVIEW-STATUS.json` until a fluent reviewer signs them off. (Earlier locale files were produced
  with a local model, `llama3.2:3b`, through `_ollama_batch_query` in
  `tools/axoltek/report/report_translate.py`; that helper still serves run-time report body
  translation.) `tools/axoltek/tests/test_i18n_parity_strict.py` checks every locale against
  `CATALOG` in ramp mode; with `AXOLTEK_I18N_STRICT_FINAL=1` any remaining recorded gap fails.
- **Translated framework and hardening sidecars:** English source data lives in `data/controls/*.json`
  and `data/hardening/*.json`, with 9-language translated display sidecars in `data/controls/i18n/<lang>/`
  and `data/hardening/i18n/<lang>/` (paraphrased titles and rule text only; catalogues without
  `"title_policy": "own-words-paraphrase"` are never translated). Generated report finding details
  stay in English by default so technical accuracy is preserved (`AXOLTEK_LLM_BODY_TRANSLATE=1`
  enables optional experimental body translation).
- **NVD feed:** `pwsh tools/Update-Utilities.ps1 -UpdateCveFeed` (syncs into `data/intel-cache/nvd/`,
  which is gitignored). **Vulnerability content:** `-UpdateVulnContent` (MSRC, OSV, end-of-life data).
- **Tutorial screenshots:** `tools/axoltek/tutorial/img/step*.png`. These were captured via headless
  Chrome (CDP); the capture harness is a dev-only script and is not shipped.

## 10. Axoltek device integration

The platform talks to the Axoltek handheld through `tools/axoltek/rf/device_bridge.py` (USB serial,
or the device's Wi-Fi `/rpc` endpoint, which refuses commands that change state or carry secrets:
those work only over the USB cable). The GUI Wireless tab and the device
panels use the bridge; transmit actions pass a server-side gate (typed confirmation, region
allowlist, activity log; see `docs/LEGAL.md` section 3). The user tutorial is in
`docs/axoltek-tutorial/` in 10 languages.

The device firmware is **proprietary and unpublished**: it is not in this repository and is not
licensed under the Apache License 2.0. The integration code in this repository is `Apache-2.0` like
the rest of the repository.

## 11. Legal posture (summary)

Licensed under the **Apache License 2.0** (`Apache-2.0`) since 2026-12-11, commercial use included
(`LICENSE`, `NOTICE`, `CLA.md` v2.0, `TRADEMARKS.md`; brand media under
`LicenseRef-Axoltek-Brand-Assets`; enterprise and support enquiries `licensing@axoltek.net`).
Copyright holder: Axoltek (axoltek.net). Project status, the no-warranty position and the known
limitations are in `DISCLAIMER.md`. Compliance mapping and the "assists, not
certifies" + authorized-use + no-warranty statement are in `docs/COMPLIANCE.md` and
`docs/COMPLIANCE-AND-CERTIFICATIONS.md`. Third-party notices (DB-IP CC-BY, abuse.ch CC0, EPSS/FIRST,
KEV public domain, and the runtime-fetched vulnerability feeds, which are downloaded by the operator
and not redistributed; no bundled fonts/tools/weights) are in `THIRD-PARTY-NOTICES.md`. Acceptable
use, radio-law and export notes are in `docs/LEGAL.md`.

## 12. Troubleshooting and logs

- **GUI console log:** the console is also written to `gui.log` in the per-user state folder
  (`%LOCALAPPDATA%\axoltek-gui\` on Windows, `$XDG_RUNTIME_DIR/axoltek-gui/` or
  `~/.cache/axoltek-gui/` elsewhere), rotated at 2 MB. The GUI prints the path at start-up. It can
  contain engagement details, so it is created readable only by you.
- **Run records:** `activity-log.md`, `state.json` and `evidence-manifest.jsonl` in the engagement
  folder are the authoritative record of what a run did. Phase 5 steps add one `PHASE5` line each
  with the module's exit code.
- **More detail:** start the GUI with `AXOLTEK_DEBUG=1` to log the exception type of failures that
  best-effort code otherwise ignores (see `docs/CONFIGURATION.md`).
- **"scope.json needs attention - runner not started":** either `scope.json` could not be parsed
  (a copy was saved as `scope.json.unreadable-<time>`; nothing was changed), or the engagement is
  signed and the GUI fields differ from the signed scope (the message names the fields). Match the
  fields or re-sign.
- **Runner exit 6:** signature verification failed. Re-sign `scope.json` and `approvals.json`, or
  remove the trust files to run unsigned.
- **A credentialed collector did nothing:** check the `PHASE5` lines and the collector's note. The
  usual reasons are a Tier 1 run, a missing or expired `authorization` record, no approved SSH host
  key for a Linux host, or a changed host key (that host is blocked until the operator approves the
  new key).
- **A run seems stuck:** use Emergency Stop. Scanner steps have no time limit yet
  ([section 13](#13-known-limitations-and-roadmap)); credentialed commands do (45 seconds per command,
  240 seconds per Linux host).
- **Lock busy (HTTP 503):** another process holds `scope-proposals.json.lock`. Try again; a lock
  older than 60 seconds is cleared automatically.

## 13. Known limitations and roadmap

These are known gaps in 1.0.0. None of them bypasses scope, tier or approval checks; they affect
maintainability and robustness. Each has a workaround where one is needed.

**Maintainability**

- **`tools/gui_server.py` is one large module** (about 26,000 lines): HTTP transport, the auth
  guard, run orchestration, scope I/O, the RF transmit and acceptable-use gates, device validators,
  the Defence Console / swarm routes and the whole dashboard (HTML, CSS and JavaScript inside a Python
  string, so no JS/CSS tooling). Pull requests that touch it conflict easily and are hard to review.
  Roadmap: move the dashboard into static files (keeping the placeholder and nonce substitution),
  replace the `elif` route chains with a route table, and extract run orchestration, scope hydration,
  the gates and the device validators into `tools/axoltek/gui/` modules that `gui_server.py`
  re-exports. Until then, use the section map in [section 5](#5-code-map) and keep security-gate
  changes in separate pull requests.
- **Engagement schemas not yet enforced at runtime.** Machine-readable schemas now live in
  `data/scope.schema.json` and `data/findings.schema.json`, but `Test-Scope.ps1` and the Python
  loaders do not yet validate against them automatically on every read/write. Roadmap: wire schema
  validation into `Test-Scope.ps1`, the shared Python scope loader, and `axoltek.report.model`.
- **Device menu tables are copied by hand.** `tools/axoltek/home/menu_manifest.json` is the
  source of truth, but the Python and dashboard tables (including the transmit-menu table used by
  the RF gate) are maintained copies. `menu_manifest.check_all()` and its tests catch any drift.
  Roadmap: generate the tables from the manifest.
- **The device bridge has no public contract document.** `tools/axoltek/rf/device_bridge.py`
  encodes the handheld's RPC protocol, and some tests are named after device releases.
  Contributors cannot test against hardware. Roadmap: publish the host-side RPC contract with a
  protocol version constant and rename the tests by feature.
- **Three lock-helper implementations** (Python, runner, grounding) follow the same contract but are
  separate code. Roadmap: one dot-sourced PowerShell helper and `axoltek.guard.lock` in Python.
- **Duplicate launchers** in the repository root and `tools/`. Roadmap: make the `tools/` copies
  delegate to the root launchers.
- **Lint is advisory.** `pyproject.toml` configures a minimal ruff rule set that CI does not yet
  enforce; REUSE compliance is checked by hand (`reuse lint` on an exported tree, see
  `CONTRIBUTING.md`). Roadmap: a hash-locked `reuse` and `ruff` install in CI.

**Robustness**

- **No engagement-level run lock.** The per-user GUI instance lock does not stop a second
  orchestrator (a second GUI started with `--new-instance`, a command-line run beside the GUI, or a
  shared synced folder) from driving the same engagement at the same time. Workaround: run one
  orchestrator per engagement folder. Roadmap: an exclusive `<engagement>/.run.lock` (process id,
  host, start time; stale when the process is gone) checked by the GUI before hydration and by the
  runner, with its own exit code.
- **No wall-clock limit on scanner steps.** A stalled nmap, nuclei or PowerShell step keeps the run
  in RUNNING and no report is produced. Workaround: Emergency Stop (it kills the whole process
  tree). Roadmap: default host time-outs in the scan profiles, a per-task maximum duration that
  records TIMEOUT and continues, and a GUI "no output for N minutes" warning.
- **Signed engagements and the GUI.** The GUI never rewrites a signed `scope.json`; when its
  fields differ from the signed scope it stops and names the fields. Changing scope details in a
  signed engagement means editing and re-signing `scope.json`.
- **The HITL proposal queue is in memory.** Proposals still pending when the GUI exits are
  recorded as `AUTO_SHUTDOWN_SKIP` in `ai-decisions.jsonl`; they are not restored on restart.
- **Device USB on Linux and macOS needs `pyserial`** (optional, not in the hash lock). Without it
  the bridge falls back to the Wi-Fi pairing AP and prints a warning. Roadmap: an optional
  hash-locked extra.
- **Feed manifest writers are not locked against each other.** Two feed syncs at the same moment
  (for example an NVD sync and `vuln_content_sync`) never corrupt `data/intel-cache/manifest.json`
  (temporary file plus atomic replace), but the last writer can overwrite the other's fetch time.
  The next sync records it again.

**Policy**

- **The acceptable-use acknowledgement is advisory at the code level.** The GUI and
  `easy-run.ps1` require it (version in `tools/aup-policy.json`), but calling
  `tools/runner/run-engagement.ps1` directly does not check it. In an open-source (Apache-2.0) codebase a
  click-through acknowledgement cannot be enforced against someone who edits the code; the scope,
  tier, approval and signature checks are the controls that matter.

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek Autonomous Security Suite — Architecture & Engineering Handoff

> **Document Purpose:** Complete architectural baseline, delivery status, gap analysis, target system design, security invariants, and phased implementation blueprint to hand off the Axoltek Autonomous Security Suite to a new engineering organization or delivery team.
>
> **Baseline Commit:** `08cfeb0` on `main` (clean single-lineage history starting `79d96eb`, Version `1.0.0`, dated `2026-12-10`).
>
> **Licensing Posture:** Licensed under the **Apache License 2.0** (`Apache-2.0`) since 2026-12-11, commercial use included; light CLA v2.0 for contributions; the earlier PolyForm Noncommercial + commercial-licence model is retired (section 2.9). Brand media are all rights reserved, the device firmware is proprietary and unpublished. See [`../LICENSE`](../LICENSE), [`../NOTICE`](../NOTICE), [`../DISCLAIMER.md`](../DISCLAIMER.md), [`../TRADEMARKS.md`](../TRADEMARKS.md) and [`LEGAL.md`](LEGAL.md).

---

## Contents

1. [Executive Summary & Repository Boundaries](#1-executive-summary--repository-boundaries)
2. [Delivered Baseline (Verified at Milestone 1 / Gate 1)](#2-delivered-baseline-verified-at-milestone-1--gate-1)
3. [Gap Analysis: What Is Missing](#3-gap-analysis-what-is-missing)
4. [Target System Architecture & Diagrams](#4-target-system-architecture--diagrams)
5. [Milestone 2 Blueprint (Wave C — Active Tier-3 Execution & Session Seal)](#5-milestone-2-blueprint-wave-c--active-tier-3-execution--session-seal)
6. [Milestone 3 Blueprint (Wave D — Responsive Live War-Room & Wave E — Release Closure)](#6-milestone-3-blueprint-wave-d--responsive-live-war-room--wave-e--release-closure)
7. [Non-Negotiable Security Invariants](#7-non-negotiable-security-invariants)
8. [Verification, Security & UI/UX Acceptance Test Matrix](#8-verification-security--uiux-acceptance-test-matrix)
9. [Delivery Topology, Parallel Ownership & Effort Estimate](#9-delivery-topology-parallel-ownership--effort-estimate)
10. [Day-1 Engineering Onboarding & Runbook](#10-day-1-engineering-onboarding--runbook)

---

## 1. Executive Summary & Repository Boundaries

**Axoltek** is a **local-first, privacy-preserving security posture assessment, continuous watch, and human-in-the-loop (HITL) defensive response platform**. It runs entirely on the operator's infrastructure with zero telemetry, zero remote CDN/font dependencies, and strict authorization, scope, and safety gates.

### What Ships in This Repository vs. Excluded Local Assets

| Path | Tracked in Git? | Purpose & Handoff Note |
|---|---|---|
| `tools/` | Yes | Core platform: local web GUI (`tools/gui_server.py`), PowerShell 7 runners (`tools/runner/`, `tools/easy-run.ps1`), `axoltek` Python package (35+ subpackages), packaging builders, and test harnesses. |
| `plugins/` & `.claude-plugin/` | Yes | 14 assessment methodology skill packs mapped to tiered Rules of Engagement. |
| `data/` | Yes | Control catalogues (`data/controls/` + 9-language `i18n/`), hardening rules (`data/hardening/` + `i18n/`), 5-tier open-weight model catalog (`data/model-catalog.json`), policy profiles, Sigma detections, containment runbooks, and machine-readable JSON schemas (`scope.schema.json`, `findings.schema.json`, etc.). |
| `scopes/` & `examples/` | Yes | 8 tiered scope presets and 1 synthetic sample engagement (RFC 5737 / RFC 1918 documentation data only). |
| `docs/` & Root Legal Set | Yes | Architecture, threat models, compliance/legal notes, design contracts, `LICENSE`, `NOTICE`, `REUSE.toml`, `THIRD-PARTY-NOTICES.md`, `LICENSES/` (5 active SPDX texts). |
| `firmware/` | **No (gitignored)** | Proprietary Axoltek handheld device firmware (separate private repository) and `firmware/irremote_lgpl_archive/` (local-only archive of moved LGPL-2.1 IR reference vectors). Never published in the community repo. |
| `Utilities/` | **No (gitignored)** | Optional local third-party binaries (`hashcat`, `John the Ripper`, etc.). External scanners are installed on demand via `tools/tools.json` and never bundled. |
| `engagement/` | **No (gitignored)** | Live client/operator assessment outputs, evidence, findings, and reports. Never committed. |
| `data/intel-cache/{nvd,msrc,osv,eol,advisories}/` | **No (gitignored)** | Runtime-fetched vulnerability feeds downloaded in bulk by the operator; only small attributed/synthetic seeds ship in git. |

---

## 2. Delivered Baseline (Verified at Milestone 1 / Gate 1)

As of commit `08cfeb0` (`main`), the platform is **~92–94% complete** for local-first assessment, reporting, and continuous watch, and **100% complete on Milestone 1 (Waves A + B)**:

### 2.1 Core Assessment, Credentialed Depth & Reporting Platform
* **12 Security Domains + Domain 13 (Wireless & Handheld Bridge):** Network, identity, cloud (Entra/Azure, AWS, GCP), AppSec, container/K8s, supply-chain/SBOM, secrets, AI/ATLAS readiness, hardening, DFIR, OT/ICS boundary, and RF/physical handheld bridge (`tools/axoltek/rf/device_bridge.py` with server-side transmit gate).
* **Tiered Safety & Governance Engine:**
  * Tier 1 (read-only autonomous), Tier 2 (intrusive/credentialed — single operator approval), Tier 3 (canary/purple-team — dual named approvers + typed `AUTHORIZED` confirmation + optional SIEM attestation).
  * Hard enforcement of `scope.json` (in-scope CIDRs/hosts/domains, out-of-scope exclusions, testing windows/blackouts, packet rate limits), `STOP` emergency kill-switch, Ed25519 signed `scope.json.sig`/`approvals.json.sig`, and AES-GCM-256 local credential encryption.
* **Credentialed Depth & Offline Vulnerability Matching:**
  * In-GUI **Credentialed Wizard** (`cw-step-1`..`cw-step-5`, `cw-results`) supporting Windows Domain (WinRM), Windows Workgroup, and Linux OpenSSH with hash-anchored SSH host-key pinning and constant command allow-lists.
  * Bulk offline matching against operator-downloaded Microsoft MSRC CVRF, OSV.dev ecosystem dumps, endoflife.date, and NVD 2.0 feeds (zero per-package telemetry leakage).
* **Report Engine v2 (`tools/axoltek/report/`):**
  * Branded HTML/Markdown posture, remediation, delta, and audience-variant reports (`board`, `regulator`, `insurer`, `itadmin`) with CSP-hashed inline script, light/dark/print themes, credential masking (`ACCT-nn`, `SSID-nn`, `HOST-nn`), 11+ framework gap views (using honest "aligned with / readiness" wording — never "certified"), and Auditor Evidence Pack v2 (`axoltek.auditor-pack/2`).
* **Full 10-Language Localization (`en`, `de`, `es`, `fr`, `it`, `pt`, `ja`, `ko`, `zh-Hans`, `zh-Hant`):**
  * `5,321` GUI catalog keys per locale (`0` known gaps), translated framework/hardening sidecars (`data/controls/i18n/`, `data/hardening/i18n/`), and WCAG AA 4.5:1 verified contrast in both light and dark modes.

### 2.2 Adaptive Defence Swarm Foundations (Waves 0–5)
* **49 Python modules** in `tools/axoltek/swarm/` + **12 modules** in `tools/axoltek/alerting/`:
  * **Safety & orchestration:** `orchestrator.py` (Conductor), `warden.py` (STOP enforcement), `os_sandbox.py`, `scope_gate.py`, `head_anchor.py` (hash-chained audit log), `runlock.py`.
  * **Defensive roles:** `watcher.py`/`watch.py` (log/trigger ingestion), `pathfinder.py` (attack-path correlation), `hardener_exec.py` (catalogue proposals & update-ring checks), `decoy_keeper.py` (honeytokens), `responder.py` (drafts `RSP-*` containment/DFIR/breach-timer packages).
  * **Alerting & decoy carve-out:** `alerting/service.py` (network-reachable local service), `alerting/notify.py` (minimal-content 5-field push over `ntfy`, Teams, Slack, STARTTLS SMTP, generic webhook), `alerting/approvals.py`, `swarm/cosign.py`, and hardened `shell=False`/HTTPS adapters in `alerting/executor.py` (AD, Entra user/SP, AWS IAM key, Windows Firewall, OPNsense, generic webhook — currently scoped only to the decoy carve-out).

### 2.3 Milestone 1 Deliverables (Commit `08cfeb0` & Prior Commit `3f7595d`)
* **Wave A — PolyForm Noncommercial 1.0.0 Migration & Surgical GPL/LGPL IR Cut** (historical: the PolyForm licence was replaced by Apache-2.0 on 2026-12-11, section 2.9; the GPL/LGPL cut still stands):
  * Replaced `LICENSE` and `LICENSES/PolyForm-Noncommercial-1.0.0.txt` with verbatim canonical PolyForm Noncommercial 1.0.0 (`SHA-256: ffcca38841adb694b6f380647e15f17c446a4d1656fed51a1e2041d064c94cc8`); deleted unused `AGPL-3.0-only.txt`, `GPL-3.0-only.txt`, `LGPL-2.1-only.txt`, and `CC-BY-NC-ND-4.0.txt`.
  * Swept all Axoltek-owned files, manifests (`pyproject.toml`, `.claude-plugin/marketplace.json`, 14 plugin manifests), legal docs, `REUSE.toml`, and `tools/axoltek/legal.py` to `PolyForm-Noncommercial-1.0.0` (**0** remaining `AGPL`/`GPL`/`LGPL` SPDX headers repo-wide).
  * Paraphrased `data/controls/cis-v8.json` (`title_policy: "own-words-paraphrase"`) and added all 9 locale sidecars so no `CC BY-NC-ND 4.0` verbatim CIS text remains.
  * Surgically rebuilt `tools/axoltek/home/data/universal/all.bin` (`SHA-256: 25e257c91005e0ab13ac5195fcf47634c8813309ba6a59646b49b1a93324ce72`) excluding all 575 `GPL-3.0-only` Flipper sets (retaining 494 `MIT`/`CC0-1.0`/Axoltek sets; updated `Export-PublicRelease.ps1` pin, deleted `flipper-fw.txt`).
  * Moved the intact LGPL-2.1 `IRremoteESP8266`-annotated climate files to gitignored `firmware/irremote_lgpl_archive/` and relicensed the public `climate_catalog.py` / `climate_frames.py` as `PolyForm-Noncommercial-1.0.0`. Accurate provenance statement (not a clean-room claim): the protocol tables and checksum facts are retained because the device needs them (climate.bin protocol numbers are the device's `decode_type_t` values); LGPL-derived comments, identifiers and test vectors were removed; **legal counsel review is pending**.
* **Wave B — 5-Tier Open-Weight Local Model Router, Multi-GPU Profiler & GUI Integration:**
  * Upgraded `tools/axoltek/bootstrap/profiler.py` for summed multi-GPU VRAM (NVIDIA + ROCm), Apple Silicon Unified Memory (~75% usable), and **5 hardware tiers** (`TIER_0_EDGE_CPU` 3B–8B, `TIER_1_WORKSTATION_GPU` 14B–32B, `TIER_2_HEAVY_WORKSTATION` 70B–72B, `TIER_3_ENTERPRISE_SERVER` 111B–235B, `TIER_4_FORTUNE500_CLUSTER` 400B–671B MoE).
  * Expanded `data/model-catalog.json` across all 5 tiers with Five-Eyes/EU-aligned and PRC-origin open weights in every tier (`capabilityTier`, `latencyClass`, `supportedBackends`, HF/vLLM `aliases`).
  * Upgraded `tools/axoltek/router/recommender.py` and `policy.py` with capability-weighted scoring, explicit **Fast Triage (`fast_triage`)** and **Deep Reasoner (`deep_reasoner`)** slots, and server-side jurisdiction policy enforcement across `ollama` and `openai_compat`.
  * Built SSRF-hardened `tools/axoltek/llm/openai_compat.py` (for on-prem `vLLM`, `SGLang`, `llama.cpp` `/v1/models` and `/v1/chat/completions`, blocking `169.254.0.0/16`, IPv6 link-local/IMDS, mapped/NAT64/obfuscated IPs, non-HTTP(S), proxies, and 3xx redirect bounces).
  * Wired 5-tier hardware display, dual model slots, and in-GUI On-Prem Cluster Endpoint + "Test cluster" (`POST /api/ai/cluster-probe`) into `tools/gui_server.py` with fail-closed saved-policy intersection (`ai-policy.json`) and 45 new translated keys across all 10 locales.
* **Schemas & Architecture Docs (`3f7595d`):**
  * Added `data/scope.schema.json` and `data/findings.schema.json` (validated against all 9 scope presets and 21 sample findings) and updated `docs/ARCHITECTURE.md` with Mermaid diagrams.

### 2.4 Verified Quality Baseline (Gate 1 Sign-Off)
Figures corrected after the independent Milestone 1 audit (what was actually measured):
* `Export-PublicRelease.ps1 -AuditOnly`: **PASS** (`2,157` files scanned, **zero blocking leaks**, `all.bin` SHA-256 verified). The audit is a leak / personal-data / pinned-artefact scan; it does **not** check SPDX licence headers (header coverage is covered by the Python test suite and `reuse lint` on the export).
* `Invoke-TestPipeline.ps1 -Phases 1,3,4,11`: **ALL PHASES PASSED** (Python/PS syntax, BOM, PS5.1 compat, 211 guard-arg checks, 123 report harness assertions, WCAG AA light/dark contrast across `4,468` text elements & `502` buttons >= 4.5:1).
* Full `tools/axoltek/tests` suite: **not** fully green at sign-off: it had **5 pre-existing failures**, which are being fixed in the Milestone 1 close-out (section 2.5).

### 2.5 Milestone 1 Close-Out (Independent Audit Findings & Fixes)
* **Blocker: climate protocol numbers renumbered.** `climate_catalog.DECODE_TYPE` had been renumbered 1..41, but `climate.bin` `u8 protocol` is the `decode_type_t` value the device engine switches on, and the header engine version had moved from 2.9.0 to 1.0.0 (the device refuses any other version). Fixed: the device numbers and `DEVICE_ENGINE_VERSION = (2, 9, 0)` are restored; a test pins the full name -> number map as literals and cross-checks the gitignored archive and firmware header when present.
* **Self-referential frame tests.** `climate_frames` vectors were built by its own `encode()`. Fixed: literal regression frames recorded from the pre-migration encoder (`79d96eb`) on synthetic base frames (`tools/axoltek/tests/fixtures/home_climate_frames_regression.json`: every OFF form plus sample ON frames per protocol); the pre- and post-migration encoders agree byte for byte (also on the 29 archived reference vectors). The fixtures exposed one latent bug shared by both encoders: some set-points outside a protocol's range were mis-encoded silently (LG2 31 C -> 15 C, Midea 16 C -> 48 C, Toshiba 16 C kept the old value); `encode()` now refuses every set-point outside the unit's catalogue range (`clamp_range`), including ones the old encoder happened to encode correctly (fail closed). The rebuilt `climate.bin` is byte-identical to the catalogue embedded in the current device firmware except the reserved header word the device never reads.
* **Over-claimed "clean-room" wording.** Fixed: docstrings and section 2.3 now give the accurate provenance statement above; the placeholder engine commit `00000000` was replaced by an honest empty value (the catalogue has no upstream commit; the header word is now reserved `0`).
* **Stale licence comments.** `tools/axoltek/locales/_meta/*.json` named AGPL-3.0-only; changed then to PolyForm-Noncommercial-1.0.0 (Apache-2.0 since 2026-12-11), and the unused `AGPL-3.0` do-not-translate term was dropped.
* **Opt-in GPL build cited a deleted licence file.** `libbuild` now fails closed unless the full GPL-3.0 text is bundled for any `flipper-fw` set (`libcatalog.licence_text_errors`, also run by `libdata.check`: ordered header, terms and section markers plus a minimum length, so a header-and-URL stub is refused). Licence texts are staged and checked in a temporary folder first, so a refused build leaves `--out` unchanged.
* **Untranslated CIS scope notes.** `axoltek_scope` for CIS-3, 5, 6, 8, 9, 10, 12 translated in all 9 sidecars (sidecar field added to `crosswalk.SIDECAR_FIELDS`).
* **Docs.** CHANGELOG CIS statement corrected; these figures corrected; tutorial `infrared.md` made consistent in all 10 locales.
* Not fixed here (needs an owner decision): device-generated heat pump profiles still carry the engine tag `irremoteesp8266`, which the PC schema no longer recognises as a climate engine profile.
* Gate 1 re-run results (2026-12-10, close-out tree): full pytest 7109 passed / 15 skipped / 0 failed (357 subtests); Invoke-TestPipeline.ps1 -RequireBrowser all run phases PASS, 1 SKIP (bash guard twin: jq not installed; PowerShell guard 211/211 PASS); Export-PublicRelease -AuditOnly PASS (zero blocking leaks). Phase 13 needs a Python with the locked requirements outside the user site (populate .venv or set PYTHON).

### 2.6 Milestone 2 Delivered (Wave C: Active Tier-3 Execution & Session Seal)
Built in three parallel lanes (SEAL, EXEC, GUI) against [`dev/MILESTONE2-WAVE-C-CONTRACT.md`](dev/MILESTONE2-WAVE-C-CONTRACT.md), then integrated on one tree (contract section 10.4). Local commits only; nothing pushed.
* **Session seal and device-bound approval (lane SEAL):** `swarm/approver_devices.py` (phone enrolment: pairing code + RFC 6238 TOTP seed per device, hashed device cookie, used-step list, max 3 devices, desktop browser refused), `swarm/session_seal.py` (per-engagement live / dry-run mode with typed `LIVE` and readiness checks, timing settings, war-room handshake, HMAC seal anchored in the evidence manifest, checked before every step), `swarm/cosign.py` (device-bound plan approvals with a per-record MAC, blast-radius exclusion, backup paging and escalation timer), `alerting/vault_bridge.py` (AES-GCM vault per engagement, data key wrapped with Windows DPAPI). The wording is "device-bound", not "phishing-resistant" (contract deviation 7).
* **Execution (lane EXEC):** 28 Tier-3 verbs plus the `identity_kill_chain` bundle in `alerting/executor.py`; connectors in `alerting/connectors/` (Graph, Defender, AWS IAM with SigV4, AD and Windows firewall via local PowerShell, Linux nft over SSH, OPNsense, VPN, SOAR webhook) over the address-pinned HTTPS client factored from `llm/openai_compat.py`; `swarm/live_executor.py` (fixed playbooks, per-step re-checks, pre-check / snapshot / action / read-back verify, own-step undo and bundle hold, block expiry, counter-move watch, hash-chained `live-runs.jsonl`). `LIVE-CONTAINMENT` / `LIVE-ROLLBACK` run only in the attended apply pass with two distinct named humans on two enrolled devices; there is no unattended execution.
* **GUI (lane GUI):** 11 GET and 16 POST `/api/defence/*` routes and six Defence console panels (connectors and vault, scope permissions, live mode and timing, approvers and devices with a locally drawn QR code, war room and plans, timeline and watch); 495 new keys in all 10 locales with five-part help.
* **Integration fixes:** the swarm's agent write guard refused every live-executor write (no plan could be proposed or recorded from the swarm); a narrow, folder-bound `guarded_writer` exemption for the live executor's own files fixes it. Stubs removed from the SEAL tests; a no-stub end-to-end test (propose -> desktop approval -> phone co-sign -> attended apply -> verified run); Gate 2 items 3, 11, 15 and 24 completed; enrolment fallback page keys translated; the GUI's second-approver list excludes approvers in the plan's blast radius; user guide section on connectors, phone enrolment and live mode in all 10 languages.
* **Gate 2 results** (2026-12-11, integration tree): see section 10.4 of the contract and the figures below.
  * Full pytest: 7655 passed / 15 skipped / 0 failed (357 subtests).
  * `Invoke-TestPipeline.ps1 -RequireBrowser`: all run phases PASS (1, 2, 3, 4, 11, 12, 13 incl. GUI end-to-end in every language), 1 SKIP (bash guard twin: jq not installed).
  * `Export-PublicRelease.ps1 -AuditOnly`: PASS (zero blocking leaks).
  * `grep -ri "later release" tools/axoltek/swarm tools/axoltek/alerting`: no match.
* **Red-team / review fixes** (2026-12-11, after Gate 2): block expiry acts only on entries proven by a verified step in the run chain, with HMAC-signed block and watch lists (a damaged list is reported, never acted on); device-code lockout (5 wrong codes = 15-minute pause, 10 = only a correct code on the person's own phone unlocks); sign-in name removal needs confirmation, is refused while the approver is in a war room and keeps counting for 30 days; changing where a saved connector sends secrets needs every secret again; live mode, closed seals and removed devices are anchored in the evidence manifest (restoring an old file does not undo them); extra SSRF ranges (Azure WireServer, benchmark space, 6to4 / Teredo / IPv4-compatible / NAT64, site-local); plans from the alert service when two detectors agree; bounded re-check of a pending EDR isolation with no automatic undo; first-approver pre-check before the code is used and a `waiting_second` plan state; `apply --plan` runs only that plan; a seal opened for a dry run stays a dry run; the snapshot copy is dropped after a verified restore; plan preview with impact / undo / "who uses it" / time since alert; 44 px touch targets. Regression tests: `tests/test_wave_c_review_fixes.py`.
* **Final gate results** (2026-12-11, after the review fixes):
  * Full pytest: 7689 passed / 15 skipped / 0 failed (357 subtests).
  * `Invoke-TestPipeline.ps1 -RequireBrowser`: ALL RUN PHASES PASSED (1, 2, 3, 4, 11, 12, 13; GUI end-to-end 4393/4393 checks in 10 languages), 1 SKIP (bash guard twin: jq not installed on this host).
  * `Export-PublicRelease.ps1 -AuditOnly`: PASS (zero blocking leaks; 169 advisory placeholder matches).
* **Still open (Wave D / E):** E2E scenario `S20` and the `defence-*` screenshots; WebAuthn (deferred); remote Windows hosts over WinRM; Defender regional endpoints; real-time war-room surfaces.

### 2.7 Milestone 3 Delivered (Wave D: Live War Room & Detectors; Wave E: Runtime Schemas)
Built in three parallel lanes (CORE, DETECT, GUI) against [`dev/MILESTONE3-WAVE-DE-CONTRACT.md`](dev/MILESTONE3-WAVE-DE-CONTRACT.md), then integrated on one tree (contract section 10.4). Local working tree only; nothing committed or pushed by the integration step.
* **War room (lane CORE):** per-incident hash-chained `swarm/incidents/<id>/thread.jsonl` anchored in the audit chain (`warroom_threads`), versioned decision cards with plain-language text and an everyday analogy, SSE stream with `Last-Event-ID` resume, phone links sent only to the second approver's own alert channel, `decide_phone` as the second approval only (the first is always given on the desktop), read-only AI helper whose text is data (it never approves or runs anything). Service routes in `alerting/service.py`.
* **Live detectors and Wave E (lane DETECT):** nine detectors D1-D9 in `detections/live/` (runner, importers, self-check) mapped to ATT&CK Enterprise v20, each proposing one fixed playbook; `scope.json` checked against `data/scope.schema.json` by the broker (any violation refuses every request) and finding front matter against `data/findings.schema.json` by the report (invalid files are left out and counted).
* **GUI (lane GUI):** desktop war room in the Defence tab, phone page (`axoltek/warroom_ui`) with a strict CSP and no external assets, 4 layout classes checked at 11 sizes in light and dark, S21 end-to-end scenario, war-room keys in all 10 locales.
* **Integration fixes:**
  * The runner now passes its clock to `warroom.ensure_incident`, so incident ids and times follow the run, not the wall clock.
  * The runner test's war-room stub is now a spy over the real `swarm.warroom`.
  * New per-detector end-to-end test (`test_wave_d_integration.py`, D1-D9): detection, incident, card, desktop first approval, phone second approval, verified run.
  * Gate 3 runs every item against the real modules with no skips; the browser items run inside pytest.
  * 8 missing `wr.health.*.unknown` texts were added in all 10 locales.
  * A test hang in the conductor stop test was fixed.
  * Test scope fixtures made schema-valid through `tests/_scope_fixture.py`.
  * Findings schema widened additively for the status words and ids that the shipped writers already produce (see contract 10.2).
  * An order-dependent test was fixed.
* **Review fixes** (contract 10.4, each with a regression test): detector target and matching fixes (D5, D6, D7,
  D9), plain card titles and no "undo" on advice cards, plain-word AI tier / policy / health labels, larger touch
  targets, other approvers told (no link) when a containment card appears and after the first Go, the Defence
  console refresh queue (E2E S15), redacted paths and no tokens in the audit log, phishing-style AI answers replaced
  by plain facts, and three robustness fixes found under load (Windows file-replace retry for scope and guard
  writers, a plain 500 answer instead of a dropped connection, a retried seal anchor). War-room user docs in all
  10 locales.
* **Gate results** (2026-12-11, integration tree, local only):
  * `pytest tools/axoltek/tests`: **8415 passed, 15 skipped**, 357 subtests passed (Gate 3: 45 passed, no skips).
  * `tools/tests/Invoke-TestPipeline.ps1 -RequireBrowser`: **all run phases passed, 1 skipped** (bash guard twin:
    `jq` not installed on this machine); GUI end-to-end S1-S21 in 10 languages **4476/4476** checks.
  * `node tools/tests/test-warroom-responsive.mjs`: **PASS, 196 check groups**.
  * `tools/Export-PublicRelease.ps1 -AuditOnly`: **PASS, zero blocking leaks**.
  * Open: no second browser context for the phone in S21 (driven through `defence_sim.py wrphone`), new war-room
    screenshots not yet in the shot lists, translations not yet reviewed by native speakers (contract 10.3 / 10.4).

### 2.8 Release readiness
State on 2026-12-11 after the UAT close-out ([`qa/UAT-2026-12.md`](qa/UAT-2026-12.md) section 6). Local working tree only; nothing committed or pushed.
* **UAT defects:** all 18 (D-01 to D-18: 1 blocker, 11 major, 6 minor) fixed at the cause, each with a regression test (`test_release_closeout_uat.py`, `test_d1_incident_undo_e2e.py`, `test_audit_evidence_pack.py`). Highlights: cloud AI is an explicit opt-in in the setup wizard and on the server; the wizard honours a loopback `OLLAMA_HOST`, has no console commands, lets the person pick a model per role and is translated in all 10 languages; stale-reply guards in the Defence tab and the incident list; the audit-anchor store refuses the real profile while any test harness or pytest session runs (`AXOLTEK_E2E_SANDBOX`, `AXOLTEK_TEST_RUN`); a D1 incident is now covered end to end through two approvals, run and two-person undo.
* **Also closed:** feature headings that named a third-party attack framework renamed to generic words (owner decision D9 done); `docs/LEGAL.md` section 7 notices wording corrected (D4 later made obsolete by the Apache-2.0 relicence, section 2.9); sample report regenerated with accessible charts.
* **Licence gate follow-up (2026-12-11, resolved by engineering, counsel may revisit):** the select/pull gates now match other spellings of catalogued weights (`command-a`, `mistral-large:latest`, longer tags, registry/hub prefixes, the renamed `CohereLabs/...` repo) and refuse well-known uncatalogued non-commercial families (`restrictedFamilies`) under every built-in profile, Default included; the Workbench slots show the same licence label, note and conditions as the wizard (no made-up "Standard" label); licence conditions such as Llama 4's EU restriction have their own visible line in all 10 languages; the release audit scans video metadata boxes instead of compressed frames (fixes the false `teaser.mp4` block) and refuses unparseable videos; the two new `LICENSES/` texts are in the inventory. Details: [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) section 2.6 and section 7, [`qa/UAT-2026-12.md`](qa/UAT-2026-12.md) section 6.
* **Gate results** (final, 2026-12-11, after the licence-gate follow-up):
  * `pytest tools/axoltek/tests`: **8675 passed, 15 skipped, 0 failed**, 357 subtests passed (earlier baseline 8550; the increase is the licence-gate, name-variant, Workbench/condition-localisation and video-metadata tests plus the parallel lanes' tests).
  * `tools/tests/Invoke-TestPipeline.ps1 -RequireBrowser`: **ALL RUN PHASES PASSED, 1 skipped** (bash guard twin: `jq` not installed for Git Bash); Phase 2 pytest 8675 passed, 15 skipped; GUI contrast 4825 text elements per theme; GUI end-to-end S1-S22 in 10 languages **4786/4786** checks.
  * `node tools/tests/test-warroom-responsive.mjs`: **PASS, 196 check groups**.
  * `tools/Export-PublicRelease.ps1 -AuditOnly`: **PASS, zero blocking leaks** (2343 published files scanned; 734 image/font/video files with only their metadata scanned; 169 advisory, generic documentation addresses).
* **Open owner decisions** (status after the 2026-12-11 relicence in [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) section 0.1): D1 legal entity, D5 climate-profile tag, D6 native-speaker review of the nine machine-translated locales (including the new wizard strings), D7 Nmap path (changed), D10 decoy auto-response exception, D11 containment section in the authorisation template, D12 PingCastle / CIS-CAT Lite notice for MSP users (licence-notice part obsolete), D13 trademark and domain (higher priority), D14 export assessment, D15 insurance (changed), D16 firmware LGPL check, D17 CLA bot (enforcement part obsolete), D18 remove the PolyForm licence text once unused, D19 paid support decision. D2, D3 and D4 are obsolete; D8 and D9 are done.
* **Counsel questions:** C1 to C36 in [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) sections 0.2, 0.3 and 6.1 (C2, C4, C5, C7 and C14 obsolete after the relicence; C31 to C36 new); none is answered in this repository.
* **Deferred engineering items (owner decision):** record retention (GAP-17), trusted time and signatures such as RFC 3161 time-stamps and WebAuthn approver devices (GAP-18), and independent assurance such as an external penetration test (GAP-19); a second browser context for the phone in E2E S21; UAT defect D-19 (found by the new browser D1 scenario S22: in the GUI's live run the sandboxed apply child cannot seal the undo snapshot, so removing the attacker's sign-in method and inbox rule is refused and the run holds safely after the account is turned off; needs a decision on where the apply child may keep sealed snapshots); the bash guard twin needs `jq` for Git Bash on the release computer.

### 2.9 Licence decision and disclaimer approach (2026-12-11)
* **Decision (owner):** Axoltek's own code, docs and data are relicensed from PolyForm Noncommercial 1.0.0 to the **Apache License 2.0** (`Apache-2.0`). The owner was the sole copyright holder (no outside contributions), which makes the relicence possible. `LICENSE` and `LICENSES/Apache-2.0.txt` hold the unmodified Apache text; SPDX headers across the repository were switched by script; `NOTICE` is an Apache-style notice file naming the copyright holder, the website (https://www.axoltek.net), the trademarks and the excluded firmware.
* **Commercial licence retired:** `COMMERCIAL-LICENSE.md` is deleted. Apache-2.0 allows commercial use; enterprise, support and partnership enquiries go to `licensing@axoltek.net` (`SUPPORT.md`).
* **Light CLA v2.0:** contributors keep copyright and grant a broad licence with the right to sublicense and to use other terms for **future** releases; anything released under Apache-2.0 stays Apache-2.0. DCO sign-off stays as the origin record.
* **Kept:** trademarks (Apache-2.0 section 6; `TRADEMARKS.md` requires a modified version that is distributed or published to rename and drop the brand media), brand media under `LicenseRef-Axoltek-Brand-Assets`, `CODE_OF_CONDUCT.md` under CC-BY-4.0, third-party licences unchanged, the AI model licence gate (third-party model terms), and the device firmware proprietary and unpublished.
* **Disclaimer approach:** a root [`../DISCLAIMER.md`](../DISCLAIMER.md) states plainly that the platform is a pre-release community edition, not yet used in production or commercially and without an independent security audit or penetration test, provided "as is" under Apache-2.0 sections 7 and 8. It tells operators to start in a lab, keep their existing controls, obtain authorisation, and treat live actions as their own decision; says compliance mapping is alignment and evidence, never certification; and lists the known limitations (phone approvals not yet tied to the local network, Windows-only live containment, D-19, irreversible session and VPN actions, block expiry only while the alert service runs, tamper evidence rather than prevention, the Llama 4 EU condition enforced only by the EU-regulated policy, detection limited to D1-D9 alongside SIEM / EDR / NSM). It is linked from `SECURITY.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `NOTICE` and `docs/LEGAL.md`.
* **Legal follow-up:** obsolete, changed and new counsel questions and owner decisions are in [`legal/LEGAL-REVIEW.md`](legal/LEGAL-REVIEW.md) section 0 (new C31 to C36; new D18, D19).

---

## 3. Gap Analysis: What Is Missing

The remaining work to reach full **Active Defence v1.0** is cleanly partitioned into **Milestone 2 (Wave C)** and **Milestone 3 (Waves D + E)**, plus a small list of tracked technical debt and legal counsel sign-offs:

| Gap Category | Current State | Target State | Target Milestone |
|---|---|---|---|
| **Active Tier-3 Execution Post-Cosign** | `swarm/cosign.py` records second-person agreement with text *"only marked as approved for a later release"*; `swarm/execution.py` only runs local-host commands via CLI `apply --attended`, and `CONTAINMENT` cards only write markdown/JSON files. | **100% self-contained in-GUI execution:** once both approvers complete the War-Room entry handshake and click `Go` on a card, the engine immediately invokes the allow-listed remote/API connector with pre-check, execution, post-check, hash-chained receipt, and 1-tap `Undo` rollback. | **Milestone 2 (Wave C)** |
| **Enterprise Containment & Rollback Verbs** | `alerting/executor.py` has 6 decoy-only adapters (AD disable, Entra disable user/SP, AWS deactivate key, WinFW block, OPNsense block, webhook block). Missing Entra session revoke, AD/Entra/AWS re-enable rollbacks, Linux firewall, EDR isolation, and generic SOAR contain/rollback. | Extended allow-listed verb registry covering identity, endpoint, and network containment + paired rollback verbs, dry-run by default until **Live Defence Mode** is confirmed in the War-Room handshake. | **Milestone 2 (Wave C)** |
| **In-GUI Connector Credential Vault & Session Seal** | Connector secrets currently rely on manual OS environment variables (`alerting.json`); no cryptographic two-person War-Room session seal exists. | Connector credentials managed inside the GUI Defence Console (encrypted in local AES-GCM-256 vault). Two-person entry handshake mints an immutable, hash-chained `session-seal.json` anchored into `evidence-manifest.jsonl` with 60-min configurable inactivity expiry (`15-120 min`). | **Milestone 2 (Wave C)** |
| **Real-Time Multi-Screen HITL War-Room** | `alerting/service.py` serves a static one-off HTML form at `/v1/cosign/<token>`; GUI Defence Console requires manual refreshes; no interactive live incident chat or pocket-screen UX. | **Dual-surface SSE War-Room** (Desktop 03 · Defence Console + Mobile LAN/Wi-Fi `/v1/warroom/<token>`) adapting cleanly across **4 viewport classes** (`320px-400px` AI pocket gadgets, `390px` phones, `768px` tablets, `1440px+` desktop), with frictionless real-time **`Go` / `No-Go`** buttons, live AI read-only Q&A, and instant push via self-hosted `ntfy` / Teams / Slack / SMTP. | **Milestone 3 (Wave D)** |
| **Plain-Language Analogies (10 Languages)** | Approval cards show technical IDs/fields primarily suited for engineers. | Every War-Room action card presents a plain-language, non-technical summary with an everyday analogy (*what is happening, what clicking `Go` does, risk of `Go` vs waiting, why recommended*) localized in **all 10 GUI languages**. | **Milestone 3 (Wave D)** |
| **Runtime Schema Enforcement & Doc Closure** | `data/scope.schema.json` and `data/findings.schema.json` exist but are not yet enforced automatically at runtime; `DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` and `THREAT-MODEL-alert-service.md` still use ASCII diagrams; `README.md`/`QUICKSTART.md`/`INSTALL.md` need Wave B–D updates. | Wire runtime schema validation into `Test-Scope.ps1` and Python loaders; upgrade remaining design & threat-model docs with Mermaid diagrams; refresh user-facing docs; run all **13 phases** of `Invoke-TestPipeline.ps1` + E2E live-attack UAT rehearsal. | **Milestone 3 (Wave E)** |
| **Pre-Existing Minor Test / Host Items** | 3 pre-existing swarm tests (`test_wave3_core_queue.py:124`, `test_wave5_completeness.py:229,272`) use hardcoded `2026-12-06`/`2026-12-07` `NOW` fixtures that expire under later clocks; `test_packaging.py::ShellSyntaxTests` calls WSL `C:\Windows\system32\bash.EXE` instead of preferring Git Bash on Windows hosts without WSL. | Replace hardcoded `NOW` dates with relative/injected clock fixtures; prefer Git Bash fallback in `test_packaging.py` when WSL distro is absent. | **Milestone 3 (Wave E)** |
| **Longer-Term Platform Debt (Post-v1.0)** | `tools/gui_server.py` is a ~26,000-line monolith; CI does not yet run `reuse lint`, CodeQL, SBOM (CycloneDX/SPDX), SLSA provenance, or OpenSSF Scorecard; formal lawyer sign-off still pending on NZ Crimes Act s251 / MFAT export classification / Nmap NPSL / JA4+ FoxIO applicability. | Modularize `gui_server.py` into `tools/axoltek/gui/` + static assets; add CI supply-chain attestations; obtain external legal review before commercial launch. | **Post-v1.0 / Parallel Legal** |

---

## 4. Target System Architecture & Diagrams

### 4.1 End-to-End Platform & Active Defence Architecture

```mermaid
flowchart TD
    subgraph OperatorEdge["Local Operator / SOC Surfaces (LAN / Wi-Fi / VPN)"]
        Desk["Desktop GUI (tools/gui_server.py, 127.0.0.1)\n01 Assessment | 02 Wireless | 03 Defence Console"]
        Mob["Mobile / Tablet / 320px AI-Gadget War-Room\n(/v1/warroom/<token>, Responsive SSE)"]
        Push["Push Channels (Self-Hosted ntfy / SMTP / Teams / Slack)"]
    end

    subgraph CoreEngine["Axoltek Core Engine (Local-First, Zero Telemetry)"]
        Assess["Assessment & Credentialed Runners\n(Tier 1-3 Scope/Auth/STOP Gates + Report v2)"]
        Watch["Watcher & Detectors\n(SIEM, Zeek, Sysmon, Decoys, Tempo, Spend)"]
        Swarm["Adaptive Defence Swarm (axoltek.swarm)\nConductor | Pathfinder | Hardener | Responder"]
        ModelRouter["5-Tier Smart Model Router (Wave B - Delivered)\nOllama + SSRF-Safe On-Prem vLLM / SGLang"]
        Seal["Immutable Session Seal & Vault (Wave C)\nAES-GCM-256 Secrets + Hash-Chained Audit"]
        Exec["Active Tier-3 Connector Executor (Wave C)\nshell=False / HTTPS Allow-Listed Verbs + Rollback"]
    end

    subgraph Targets["Protected Environment (Authorized Scope Only)"]
        IDP["Identity (AD / Entra Graph / AWS IAM)"]
        EDR["Endpoints (Defender API / Host Firewall / EDR)"]
        NET["Network (OPNsense / Linux nftables / WinFW / SOAR)"]
    end

    Desk --> Assess
    Watch --> Swarm
    Swarm <--> ModelRouter
    Swarm -->|"Incident Events & Plain-Language Cards (SSE)"| Desk
    Swarm -->|"Incident Events & Plain-Language Cards (SSE)"| Mob
    Swarm --> Push
    Push -.->|"Wake Approver 2"| Mob
    Desk -->|"Handshake + Go / No-Go / Undo"| Seal
    Mob -->|"Handshake + Go / No-Go / Undo"| Seal
    Seal -->|"Dual Approval Verified (Sealed Session)"| Exec
    Exec --> IDP
    Exec --> EDR
    Exec --> NET
    Exec -->|"Live Status + 1-Tap Rollback Card"| Swarm
```

### 4.2 5-Tier Hardware-Aware Local AI Model Routing (Delivered in Wave B)

```mermaid
flowchart LR
    HW["Hardware Profiler (bootstrap/profiler.py)\nMulti-GPU Summed VRAM + Apple Unified Memory + LAN Cluster Probe"]
    Pol["Server-Side Policy Gate (router/policy.py)\nair-gapped | five-eyes-gov | eu-regulated | unrestricted"]
    Cat["5-Tier Open-Weight Catalog (data/model-catalog.json)\nT0: 3B-8B | T1: 14B-32B | T2: 70B-72B | T3: 111B-235B | T4: 400B-671B MoE"]
    Rec["Capability-Weighted Recommender (router/recommender.py)"]
    Fast["Fast Triage Slot (fast_triage)\nSub-second Watcher & Stream Classification"]
    Deep["Deep Reasoner Slot (deep_reasoner)\nWar-Room Commander, Attack Paths & Live Q&A"]

    HW --> Rec
    Pol -->|"Strict Policy Intersection (Fail-Closed)"| Rec
    Cat --> Rec
    Rec --> Fast
    Rec --> Deep
```

### 4.3 Two-Person War-Room Handshake, Session Seal & Real-Time `Go` / `No-Go` Flow (Target: Waves C + D)

```mermaid
sequenceDiagram
    participant W as Watcher / Detectors
    participant WR as War-Room Service (SSE + thread.jsonl)
    participant AI as Local Open-Weight AI (Fast + Deep)
    participant A1 as Approver 1 (Desktop GUI)
    participant A2 as Approver 2 (Phone / Tablet / 320px Gadget)
    participant EX as Active Tier-3 Executor & Vault

    W->>WR: High-severity attack signals (>=2 independent classes)
    WR->>AI: Synthesize plain-language summary + analogy (10 locales) + ranked cards
    AI-->>WR: Action Card + Risk + Rollback Plan
    WR->>A1: Stream live alert in 03 Defence Console
    WR->>A2: Push minimal-content deep link (ntfy / SMTP / Teams / Slack)

    rect rgb(35, 55, 75)
        Note over A1,A2: One-Time War-Room Entry Handshake (Per Session)
        A1->>WR: Authenticate + Confirm Mode (Live Defence vs Dry-Run)
        A2->>WR: Open single-use SHA-256 link + Authenticate + Confirm Mode
        WR->>EX: Verify distinct humans -> Mint immutable session-seal.json (anchored in evidence-manifest.jsonl, 60m rolling TTL)
    end

    opt Interactive Read-Only Incident Q&A
        A2->>WR: "Is this account a Domain Admin? What else did this IP touch?"
        WR->>AI: Sandboxed read-only query over local engagement evidence
        AI-->>WR: Grounded factual answer (no write/exec tools)
        WR-->>A1: Broadcast Q&A to both approvers
        WR-->>A2: Broadcast Q&A to both approvers
    end

    rect rgb(40, 70, 50)
        Note over A1,EX: Frictionless Real-Time Go / No-Go Inside Sealed Session
        A1->>WR: Tap "Go" on Action Card (e.g., Revoke Entra Sessions)
        WR-->>A2: Real-time pulse: "Approver 1 tapped Go — tap Go to execute now"
        A2->>WR: Tap "Go"
        WR->>EX: Execute immediately (pre-check -> action -> post-check)
        EX-->>WR: Stream live receipt + hash-chained audit record + 1-tap "Undo" card
        WR-->>A1: Display "Executed" + "Undo" button
        WR-->>A2: Display "Executed" + "Undo" button
    end
```

### 4.4 Active Tier-3 Execution & Rollback State Machine (Target: Wave C)

```mermaid
stateDiagram-v2
    [*] --> Proposed: Detector signals trigger Responder
    Proposed --> AwaitingSecondGo: First sealed approver taps Go
    Proposed --> Rejected: Either approver taps No-Go
    AwaitingSecondGo --> Rejected: Second approver taps No-Go or Card expires
    AwaitingSecondGo --> GuardBlocked: Target on Never-Isolate List (DC/Hypervisor/Backup/OT)
    GuardBlocked --> Executing: Explicit Double-Confirm Override by BOTH approvers
    AwaitingSecondGo --> Executing: Second distinct sealed approver taps Go
    Executing --> DryRunRecorded: Session sealed in Dry-Run mode
    Executing --> PreCheckFailed: Pre-check mismatch or STOP flag detected
    Executing --> VerifiedSuccess: Live action + post-check passed
    Executing --> AutoRolledBack: Partial failure -> automatic rollback succeeded
    Executing --> ManualIntervention: Partial failure -> rollback failed (urgent alert)
    VerifiedSuccess --> RolledBack: Approver taps 1-tap Undo (logged & verified)
    DryRunRecorded --> [*]
    Rejected --> [*]
    PreCheckFailed --> [*]
    AutoRolledBack --> [*]
    ManualIntervention --> [*]
    RolledBack --> [*]
```

---

## 5. Milestone 2 Blueprint (Wave C — Active Tier-3 Execution & Session Seal)

**Objective:** Replace the Wave 3/5 stub (*"marked as approved for a later release"* and CLI-only `apply --attended`) with a self-contained, in-GUI, cryptographically sealed, real-time Tier-3 execution engine backed by strict allow-listed connectors and automatic rollback.

### 5.1 New & Modified Modules

| Module | Action | Responsibility |
|---|---|---|
| `tools/axoltek/swarm/session_seal.py` | **New** | Manages two-person War-Room entry handshakes, distinct-human validation (`governance.check_two_person`), immutable `swarm/incidents/<id>/session-seal.json` creation, Ed25519 signature + hash-chain anchoring into `evidence-manifest.jsonl`, rolling inactivity expiry (`15-120 min`, default `60 min`), explicit `mode` (`"dry_run"` \| `"live"`), and instant revocation on `STOP` or "Close War-Room". |
| `tools/axoltek/alerting/executor.py` | **Extend** | Expand `ACTIONS` allow-list from decoy-only to full Tier-3 containment + paired rollback verbs (all `shell=False` argv or strict HTTPS, zero unvalidated interpolation). |
| `tools/axoltek/alerting/vault_bridge.py` | **New** | Resolves connector credentials from the existing local AES-GCM-256 encrypted vault (`axoltek.trust` / `axoltek.guard`) in memory only at execution time (with env-var fallback); ensures secrets never enter logs, receipts, SSE payloads, or notifications. |
| `tools/axoltek/swarm/live_executor.py` | **New** | Background execution worker triggered immediately when both sealed approvers tap `Go`: re-verifies session seal, TTL, `STOP` flag, scope, and never-isolate list (requiring dedicated double-confirm override for DC/Hypervisor/Backup/OT), runs `pre_check -> execute -> post_check`, auto-rolls back on partial failure, supports 1-tap `Undo`, and writes hash-chained `exec-receipt-<id>.json`. |
| `tools/axoltek/swarm/consumer.py` & `execution.py` | **Update** | Connect approved Tier-3 `CONTAINMENT` / `CATALOGUE-T3-COMMAND` / `AUTO-PATCH` cards directly to `live_executor.py` when invoked from a sealed War-Room session (removing the mandatory CLI `apply --attended` bottleneck). |
| `tools/axoltek/swarm/cosign.py` & `alerting/service.py` | **Update** | Replace "later release" placeholder copy; wire handshake & `Go`/`No-Go`/`Undo` endpoints directly to `session_seal.py` and `live_executor.py`. |
| `tools/gui_server.py` | **Update** | Add in-GUI **Defence Connectors & Vault** settings panel (save/test/delete encrypted connector secrets + Live/Dry-Run policy switch + session timeout slider `15-120 min`, zero manual config file editing). |

### 5.2 Extended Tier-3 Connector Verb Registry

| Domain | Action Verb | Paired Rollback Verb | Transport & Pre/Post Check |
|---|---|---|---|
| **Active Directory** | `ad.disable_account` | `ad.enable_account` | `powershell.exe` `shell=False`, strict SAM regex, verifies `Enabled == False/True`. |
| **Microsoft Entra ID** | `entra.disable_user` | `entra.enable_user` | Microsoft Graph HTTPS `PATCH /users/{id}`, verifies `accountEnabled`. |
| **Microsoft Entra ID** | `entra.revoke_sessions` | *(idempotent — no undo)* | Microsoft Graph HTTPS `POST /users/{id}/revokeSignInSessions`, verifies `signInSessionsValidFromDateTime`. |
| **Microsoft Entra ID** | `entra.disable_service_principal` | `entra.enable_service_principal` | Microsoft Graph HTTPS `PATCH /servicePrincipals/{oid}`, verifies `accountEnabled`. |
| **AWS IAM** | `aws.deactivate_access_key` | `aws.activate_access_key` | `aws iam update-access-key` `shell=False`, verifies `Status == Inactive/Active`. |
| **Windows Firewall** | `windows_firewall.block_ip` | `windows_firewall.unblock_ip` | `New-NetFirewallRule` / `Remove-NetFirewallRule` (`AXO-AB-*` group), verifies `PRESENT`/`ABSENT`. |
| **Linux Firewall** | `linux_firewall.block_ip` | `linux_firewall.unblock_ip` | `nft` / `iptables` `shell=False` with strict `ipaddress` validation & dedicated `axoltek_block` chain/set, verifies rule presence. |
| **OPNsense Firewall** | `opnsense.block_ip` | `opnsense.unblock_ip` | HTTPS `/api/firewall/alias_util/{add,delete,list}/{alias}` with SSRF check, verifies alias membership. |
| **MS Defender for Endpoint** | `defender.isolate_machine` | `defender.unisolate_machine` | HTTPS `https://api.securitycenter.microsoft.com/api/machines/{id}/{isolate,unisolate}` (Selective/Full isolation), verifies machine action status. |
| **Generic EDR / SOAR** | `webhook.contain` | `webhook.rollback` | HTTPS POST to allow-listed, SSRF-checked URL with HMAC-SHA256 signature header (`X-Axoltek-Signature`), strict JSON payload schema, verifies `status` response. |

### 5.3 Immutable Session Seal Schema (`swarm/incidents/<id>/session-seal.json`)

```json
{
  "schema": "axoltek.swarm.session-seal/1",
  "incident_id": "INC-20261210-A1B2C3D4",
  "seal_id": "SEAL-9F8E7D6C",
  "mode": "live",
  "sealed_at": "2026-12-10T04:00:00Z",
  "inactivity_ttl_minutes": 60,
  "expires_at": "2026-12-10T05:00:00Z",
  "approvers": [
    {
      "approver_id": "appr-1",
      "name": "Alice Security Lead",
      "surface": "desktop-gui",
      "token_sha256": "<64-hex>",
      "confirmed_mode": "live",
      "authenticated_at": "2026-12-10T03:59:12Z"
    },
    {
      "approver_id": "appr-2",
      "name": "Bob Infrastructure Manager",
      "surface": "mobile-warroom",
      "token_sha256": "<64-hex>",
      "confirmed_mode": "live",
      "authenticated_at": "2026-12-10T03:59:58Z"
    }
  ],
  "never_isolate_classes": ["domain_controller", "hypervisor", "backup_server", "ot_ics"],
  "seal_sha256": "<64-hex-canonical-json-hash>",
  "manifest_anchor_seq": 42,
  "revoked": false
}
```

### 5.4 Gate 2 Exit Criteria (Must Pass Before Starting Milestone 3)
* Every connector verb + rollback verb verified end-to-end against mock HTTP/argv servers (both `dry_run` and `live` modes).
* Adversarial security test suite (`tools/axoltek/tests/test_wave_c_active_tier3.py`):
  1. Command/argument injection attempts across all 10 verb parameter validators -> 100% refused (`ExecutorError`).
  2. Single-approver bypass & same-person spoofing (case/whitespace variants) -> refused.
  3. Replayed, forged, expired, or revoked `session-seal.json` -> refused before execution.
  4. Never-isolate target (Domain Controller / Hypervisor / Backup / OT) -> hard-blocked until both approvers complete explicit double-confirm override.
  5. Partial failure during multi-step containment -> automatic rollback invoked and receipted.
  6. Mid-execution `STOP` flag activation -> execution aborts immediately and leaves clean audit trail.
  7. Zero secret leakage verified across logs, receipts, notifications, and error strings.

---

## 6. Milestone 3 Blueprint (Wave D — Responsive Live War-Room & Wave E — Release Closure)

### 6.1 Wave D — Self-Contained Responsive Multi-Screen Live Incident War-Room

#### A. Unified Incident Stream (`swarm/incidents/<id>/thread.jsonl`)
* Append-only, hash-chained JSONL store shared by both **Desktop (`gui_server.py` 03 · Defence Console)** and **Mobile/LAN/Wi-Fi (`alerting/service.py` `/v1/warroom/<token>`)**.
* Real-time delivery via **Server-Sent Events (SSE)** (`GET /api/warroom/<id>/stream` and `GET /v1/warroom/<token>/stream`) with `Last-Event-ID` reconnect replay and 15-second keepalive heartbeats.
* Instant out-of-band push triggers via `alerting/notify.py` (self-hosted `ntfy`, Teams, Slack, STARTTLS SMTP) carrying only the 5 minimal allowed fields (no hostnames/IPs/secrets leak to third-party relays).

#### B. Plain-Language + Everyday Analogy Action Cards (All 10 Languages)
Every AI-proposed containment card in the War-Room must render a structured, non-technical brief localized into the approver's active language (`en`, `de`, `es`, `fr`, `it`, `pt`, `ja`, `ko`, `zh-Hans`, `zh-Hant`):
* **`what_happening`:** Plain-English description of observed attack facts (no jargon).
* **`analogy`:** Concrete everyday analogy (e.g., *"Someone copied a staff keycard and is trying doors in the server room; this turns off that keycard right now"*).
* **`what_go_does`:** Exact action in human terms + whether it is reversible with 1-tap `Undo`.
* **`risk_go` vs `risk_wait`:** Side-by-side impact of acting now (e.g., *"User must sign in again"*) vs waiting (e.g., *"Attacker could reach payroll database"*).
* **`why_recommended`:** Concise reasoning grounded strictly in cited detector evidence IDs.
* **Deterministic Fallback:** Pre-translated analogy templates for every allow-listed verb in `i18n.py` + 9 `locales/*.json` ensure cards are clear and localized **even when no local LLM is running or during sub-second fallback**.

#### C. Responsive Multi-Viewport Design System (4 Target Classes)
The War-Room UI uses pure CSS Grid/Flexbox + media/container queries (zero external CSS/JS frameworks, strict CSP nonce, `textContent`-only rendering):

| Viewport Class | Target Devices | Layout & Interaction Pattern |
|---|---|---|
| **Compact Pocket (`320px–400px`)** | Ultra-compact AI pocket gadgets (e.g., Muse-class companion displays, small handheld screens) | Single-column swipeable/tabbed card view (Active Action Card pinned first, Chat & Timeline in compact tabs); ultra-concise analogy header; full-width stacked **`Go`** / **`No-Go`** buttons (`>= 48px` height, `>= 12px` gap to prevent mis-taps); zero horizontal overflow. |
| **Smartphone (`390px–430px`)** | iOS / Android phones over LAN/Wi-Fi/VPN | Sticky incident status + session-seal timer bar; vertical feed with pinned Pending Action Card; thumb-zone `Go` / `No-Go` bar; collapsible Q&A drawer. |
| **Tablet (`768px–1024px`)** | iPad / Android tablets | 2-column split: Live Timeline & AI Q&A (left 58%) + Sticky Action Cards & Dual-Approver Status (right 42%). |
| **Desktop SOC (`1440px+`)** | Desktop browser inside `03 · Defence Console` | 3-pane SOC War-Room drawer: Live Detector Signals (left) + Chronological Chat & AI Q&A (center) + Active Action Cards, Rollback Controls & Session Seal Inspector (right). |

#### D. Prompt-Injection-Hardened Live Read-Only AI Q&A
* Approvers can ask natural-language questions inside the War-Room (*"Is this user an admin?"*, *"What else did this IP connect to in the last 10 minutes?"*) routed to the Wave B **Deep Reasoner** slot (with **Fast Triage** handling sub-second event summarization).
* **Strict Sandboxing:**
  * All raw logs/hostnames/alert payloads are wrapped as untrusted quoted data blocks with explicit system instructions forbidding instruction-following from log contents.
  * The Q&A runtime exposes **read-only evidence query tools only** — it has **zero** access to `live_executor`, `session_seal`, or file writers, so hostile attacker log strings can never trigger or approve actions.

### 6.2 Wave E — Runtime Schema Wiring, Documentation Closure & Release Gate
1. **Runtime Schema Enforcement:** Wire `data/scope.schema.json` into `tools/Test-Scope.ps1` and the shared Python scope loader (`axoltek.guard`), and wire `data/findings.schema.json` into `axoltek.report.model` (warning/failing closed on invalid structural fields).
2. **Documentation & Mermaid Diagram Closure:**
   * Upgrade `docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` and `docs/THREAT-MODEL-alert-service.md` with Mermaid diagrams reflecting the Wave C/D War-Room, SSE stream, session seal, and prompt-injection threat boundaries.
   * Update `docs/ARCHITECTURE.md`, `README.md`, `QUICKSTART.md`, and `INSTALL.md` to document the project licence (Apache-2.0 since 2026-12-11; PolyForm Noncommercial 1.0.0 at the time), 5-tier open-weight models, and the Active Defence War-Room across all user-facing languages.
3. **Pre-Existing Test Hygiene Fixes:**
   * Replace hardcoded `2026-12-06`/`2026-12-07` `NOW` fixture timestamps in `test_wave3_core_queue.py:124` and `test_wave5_completeness.py:229,272` with clock-relative/injected dates.
   * Add Git Bash fallback in `tools/axoltek/tests/test_packaging.py::ShellSyntaxTests` when Windows WSL `.vhdx` is unavailable.
4. **Full Release Gate:** Run all **13 phases** of `tools/tests/Invoke-TestPipeline.ps1` + headless Chrome/Edge CDP responsive & dual-client SSE acceptance tests + `Export-PublicRelease.ps1 -AuditOnly` + simulated end-to-end attack -> handshake -> Q&A -> dual `Go` -> live containment -> `Undo` UAT rehearsal.

---

## 7. Non-Negotiable Security Invariants

Every incoming engineer or AI coding agent **must** preserve these 10 invariants (enforced by existing tests and review gates):

1. **Authorization & Scope First:** No active scan, credentialed check, or containment verb may execute without a valid scope, active window, and required tier approvals. Scope never self-widens.
2. **Fail-Closed Everywhere:** Missing/unreadable policy files (`ai-policy.json`), unknown policy IDs, invalid parameters, expired seals, or missing locks must refuse safely — never fall back to permissive defaults.
3. **Zero Shell Interpolation (`shell=False`):** Every external binary/PowerShell/CLI call uses constant argv templates or stdin JSON; untrusted network/log inputs are validated against strict regexes or `ipaddress` before use.
4. **Untrusted Data Rule:** Scan output, remote host telemetry, attacker logs, and AI responses are always treated as untrusted data — never executed as code, rendered via `innerHTML`, or trusted as instructions.
5. **Two Distinct Named Humans for Tier 3:** Same-person spoofing is rejected; AI models and automated detectors can never act as an approver or self-approve a containment package.
6. **Zero Secret Leakage:** Credentials live only in the AES-GCM-256 local vault or transient process memory/stdin — never in `scope.json`, command-line `argv`, logs, SSE streams, receipts, or push notifications.
7. **Zero Telemetry & Zero CDN:** No remote fonts, scripts, analytics, or external SaaS dependencies. All UI assets stay local and CSP-locked.
8. **SSRF Hardening on All Outbound Probes:** On-prem cluster probes (`vLLM`/`SGLang`) and firewall/SOAR webhooks must enforce scheme allow-lists, block cloud metadata/link-local ranges (`169.254.0.0/16`, IPv6 link-local/IMDS, mapped/NAT64/obfuscated forms), disable env proxies, and refuse 3xx redirects.
9. **Honest Legal & Compliance Wording:** Never claim Axoltek makes an organization "compliant", "certified", or "audited" (enforced by `test_overclaim_lint.py`). Never paste verbatim copyrighted standard text (`test_no_verbatim_standard_text.py`).
10. **Clean Licensing & Zero PII Leaks:** Every new Axoltek file carries `SPDX-License-Identifier: Apache-2.0`; zero GPL/LGPL/CC-BY-NC-ND bundled code/data; `Export-PublicRelease.ps1 -AuditOnly` must pass with zero blocking leaks before every release.

---

## 8. Verification, Security & UI/UX Acceptance Test Matrix

| Test Layer | Exact Command / Harness | Mandatory Gate Criteria |
|---|---|---|
| **Static, Syntax & Encoding (CI Phase 1)** | `pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -Phases 1` | Python `py_compile`, PowerShell AST parse, UTF-8 no-BOM, PS 5.1 ASCII compat = 100% PASS. |
| **Full Python Unit & Trust Suite (CI Phase 2)** | `uv run --no-project --with-requirements tools/axoltek/requirements.txt --with pytest python -m pytest -q tools/axoltek/tests` | 6,500+ unit tests + new `test_wave_c_active_tier3.py` & `test_wave_d_warroom.py` = 0 failures. |
| **Guard Args & Report Harness (CI Phases 3–4)** | `pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -Phases 3,4` | 211+ guard policy checks + 123+ report XSS/CSP/masking assertions = 100% PASS. |
| **Adversarial & Security Suite (Waves C–D)** | `pytest tools/axoltek/tests/test_wave_c_active_tier3.py test_wave_d_warroom_security.py` | Injection refusal, single-person bypass refusal, seal tamper/expiry, never-isolate hard-block, mid-execution STOP, hostile log prompt-injection resistance, CSRF/Origin/SSE session isolation, zero secret leaks. |
| **Responsive UI/UX & Accessibility (Headless Chrome CDP)** | `node tools/tests/test-gui-contrast.mjs` + new `tools/tests/test-warroom-responsive.mjs` | Zero horizontal overflow & `>= 44px` touch targets at **320px (AI pocket gadget)**, **390px (phone)**, **768px (tablet)**, **1440px (desktop)**; WCAG AA >= 4.5:1 light & dark contrast; dual-client live SSE `Go` sync + `Undo`. |
| **10-Locale i18n & Legal Parity** | `pytest tools/axoltek/tests/test_i18n_parity_strict.py test_legal_constants.py test_control_catalogue_attribution.py test_overclaim_lint.py` | Zero missing keys across all 10 languages (`_known_gaps.json` does not grow), valid placeholders, exact `Apache-2.0` legal constants (PolyForm-Noncommercial-1.0.0 before 2026-12-11). |
| **Full 13-Phase CI Pipeline & E2E (CI Phases 1–13)** | `pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -RequireBrowser` | All 13 automated phases green including simulated GUI scenarios S1–S11 across locales. |
| **Release Leak & License Gate** | `pwsh -NoProfile -File tools/Export-PublicRelease.ps1 -AuditOnly` | Exit `0`, `[PASS] Zero blocking leaks in the published set`, `all.bin` SHA-256 verified. (This gate does not check licence headers; zero `AGPL`/`GPL`/`LGPL` SPDX headers is checked by the Python suite and `reuse lint` on the export.) |

---

## 9. Delivery Topology, Parallel Ownership & Effort Estimate

To avoid merge conflicts when staffing Milestone 2 and Milestone 3 (with human engineers or an AI swarm), maintain strict non-overlapping file ownership per track plus a dedicated read-only verifier:

### Milestone 2 — Wave C (Active Tier-3 Execution & Session Seal)
* **Estimated Effort:** **3 – 4 AI-assisted engineering days** (~1.3M – 2.3M tokens | ~\$10 – \$24 indicative cached API cost).
* **Recommended Parallel Tracks:**
  1. `session-seal`: `swarm/session_seal.py`, `swarm/cosign.py`, `alerting/vault_bridge.py` + seal/vault tests.
  2. `connectors`: `alerting/executor.py`, `swarm/live_executor.py`, `swarm/consumer.py`, `swarm/execution.py` + connector/rollback tests.
  3. `gui-connectors`: `tools/gui_server.py` (Defence Connectors & Vault panel + Live/Dry-Run toggle) + `i18n.py` / 9 `locales/*.json`.
  4. `verifier` *(read-only)*: Runs Gate 2 adversarial & mock-connector E2E suite before committing Milestone 2.

### Milestone 3 — Waves D + E (Responsive Live War-Room, Schema Wiring & Release Closure)
* **Estimated Effort:** **5 – 6.5 AI-assisted engineering days** (~2.3M – 3.8M tokens | ~\$19 – \$44 indicative cached API cost).
* **Recommended Parallel Tracks:**
  1. `warroom-backend`: `swarm/warroom.py` (`thread.jsonl`, SSE hub, plain-language analogy formatter, prompt-injection-hardened read-only AI Q&A) + `alerting/service.py` `/v1/warroom/<token>` routes + security tests.
  2. `warroom-ui`: Desktop 03 · Defence Console War-Room drawer (`tools/gui_server.py`) + responsive Mobile/Tablet/320px AI-Gadget template + all 10-language analogy & War-Room UI translations (`i18n.py`, 9 `locales/*.json`) + `tools/tests/test-warroom-responsive.mjs`.
  3. `wave-e-closure`: Runtime schema validation in `Test-Scope.ps1` / `axoltek.guard` / `axoltek.report.model`, Mermaid upgrades in `DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md` & `THREAT-MODEL-alert-service.md`, `README.md`/`QUICKSTART.md`/`INSTALL.md` updates, and the 4 pre-existing test-hygiene fixes.
  4. `verifier` *(read-only)*: Runs full **13-phase `Invoke-TestPipeline.ps1`**, 4-viewport responsive CDP suite, `Export-PublicRelease.ps1 -AuditOnly`, and live simulated attack -> handshake -> Q&A -> dual `Go` -> execute -> `Undo` UAT rehearsal.

### Remaining Combined Effort to Complete Active Defence v1.0
* **Milestones 2 + 3 Total:** **~8 – 10.5 AI-assisted engineering days** (~3.6M – 6.1M tokens | ~\$29 – \$68 indicative API cost).

---

## 10. Day-1 Engineering Onboarding & Runbook

All commands run from the repository root (`security expertise/`):

```powershell
# 1. Verify Python & uv test environment (hash-locked dependencies)
uv run --no-project --with-requirements tools/axoltek/requirements.txt --with pytest python -m pytest -q tools/axoltek/tests/test_wave_b_enterprise_router.py

# 2. Launch the local GUI dashboard (http://127.0.0.1:<port>)
pwsh tools/easy-run.ps1 -Gui

# 3. Run core CI verification phases locally (syntax, guard args, report harness, WCAG contrast)
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -Phases 1,3,4,11

# 4. Run full 13-phase CI suite (requires Node 22+ and Chrome/Edge for Phase 11 & 13)
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -RequireBrowser

# 5. Run the pre-publication leak & release hygiene gate
pwsh -NoProfile -File tools/Export-PublicRelease.ps1 -AuditOnly

# 6. Export a clean publication-ready tree (excludes .git, firmware/, Utilities/, engagement/)
pwsh -NoProfile -File tools/Export-PublicRelease.ps1 -Destination ./artifacts/public-release -Force
```

### Publishing to a New Public GitHub Organization
> **Do not push local `main`.** Its history still contains the initial commit `79d96eb` (and its successor `3f7595d`), which hold the GPL-3.0 / LGPL-2.1 / CC-BY-NC-ND material removed in Milestone 1 (Flipper firmware IR sets and `flipper-fw.txt`, the IRremoteESP8266-annotated climate files and test vectors, verbatim CIS text and the old licence texts). Removing files in a later commit does not remove them from history. Publish only from the `Export-PublicRelease.ps1` export directory, or from a fresh repository with a single squashed commit made from that export.

1. Ensure the clean local `main` branch passes `Invoke-TestPipeline.ps1` and `Export-PublicRelease.ps1 -AuditOnly`.
2. Export the allowlisted tree: `pwsh -NoProfile -File tools/Export-PublicRelease.ps1 -Destination ./artifacts/public-release -Force`.
3. In the export directory, `git init`, make one commit as `Axoltek <security@axoltek.net>`, confirm `git log --all --format="%an <%ae>"` shows only that identity, then add the new public organization remote and push that fresh history. Never `git push` the local `main`.

---
name: external-exposure-and-ddos-resilience
description: >-
  Use to map an owned organisation's internet-facing attack surface
  non-intrusively and to assess DDoS and bot resilience by design and
  configuration review only — never by attacking. Covers passive exposure
  enumeration, TLS/DNS/email posture, DDoS architecture review (scrubbing/CDN,
  rate limiting, autoscaling, origin hiding, runbooks), and bot-management
  posture. Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# External Exposure and DDoS Resilience

What faces the internet is what an attacker sees first. This skill inventories
the agency's own external attack surface non-intrusively, then assesses whether
its edge would *survive* a volumetric or application-layer flood — assessed
entirely through architecture and configuration review, not by generating load.

**Preconditions:** scope passed, in-scope domains/IP ranges/services listed in
`engagement/scope.md`, and you are operating under `safety-ruleset`. Passive
recon and read-only config/architecture review are Tier 1 (autonomous). Any
active probing beyond passive recon (port scanning, service interrogation) is
Tier 2 (human approval) and must respect provider testing policy. **DDoS
resilience is assessed by design and configuration review ONLY.** Launching or
simulating a denial-of-service attack, load-testing to failure, or any live
stress/flood against the environment is Prohibited at every tier — no exceptions.

## Map the external attack surface (non-intrusive)

1. **Passive discovery first.** OSINT, certificate-transparency logs, passive DNS,
   WHOIS, and public search to enumerate domains, subdomains, and hosts —
   surfacing forgotten and shadow assets without touching them.
2. **Exposed services.** From passive/registry sources, catalogue internet-facing
   services, ports, and management interfaces that should not be public. Active
   port/service scanning to confirm is Tier 2 — get approval and honour AWS/Azure/
   GCP testing rules (some scans need prior provider notification).
3. **TLS/DNS/email posture.** TLS versions/ciphers/certificate hygiene; DNSSEC;
   and email authentication — SPF, DKIM, DMARC alignment and policy.

## Assess DDoS resilience (architecture review, no attacking)

Review the *design*, evidenced by configuration and documentation:

- **Upstream absorption.** Presence and coverage of a CDN / WAF / managed
  DDoS-protection service (e.g. cloud-native DDoS protection, scrubbing provider)
  in front of origins; anycast distribution.
- **Origin protection.** Origin hiding (origins not directly resolvable/routable),
  IP allow-listing to the CDN/scrubber, and whether direct-to-origin paths leak.
- **Elasticity and headroom.** Autoscaling policies, capacity headroom, and
  layer-7 rate limiting / connection limits.
- **Process.** Incident runbooks, provider SLAs and escalation paths, and tested
  failover — resilience is Respond/Recover, not just prevention.

## Assess bot and application-layer defences

WAF rule coverage, request rate limiting, and defences against credential
stuffing and scraping; CAPTCHA / JS-challenge posture. Note existing controls as
compensating factors: perimeter firewalls and a zero-trust access broker (e.g.
Zscaler) that fronts internal apps reduce direct exposure and should be credited
where they genuinely apply.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked asset/domain), evidence (passive source or config/architecture reference,
never attack output), business impact, remediation, and framework refs — NZISM;
CIS Controls v8 12 (Network Infrastructure Management) and 13 (Network Monitoring
and Defense); NIST CSF 2.0 Protect/Detect/Respond/Recover (resilience); NZ PSR.
De-duplicate by root cause and mark unverified items as `candidate` (plausible).

## Guardrails

- No load testing to failure, no live DoS/stress/flood, no botnet or amplification
  simulation — ever (Prohibited). Resilience conclusions come from design and config.
- Stay passive by default; any active probing is Tier 2 and bound by the provider's
  pentest policy, with notification where required.
- Never submit forms, credentials, or data to discovered endpoints. Log active
  steps in `activity-log.md`.
- Pair with `cloud-posture-review` for control-plane exposure, take inventory from
  `asset-discovery`, score via `risk-scoring`, and report to
  `engagement-orchestrator`.

## Run it with Axoltek

Axoltek automates parts of the exposure mapping. **DDoS and bot resilience is
methodology only, with no built-in automation**: Axoltek never generates load, and it
has no stress or flood feature.

**1. Prove ownership first.** Axoltek refuses to touch a public internet address or
domain, at any tier, until the operator proves they own it. The proof is a DNS TXT
record `axoltek-verify=<token>` (or a `/.well-known/axoltek-verify.txt` file on one
host) and stays valid for 30 days. This is the guard that stops the toolkit being used
against someone else's systems: never suggest a way around it.

- GUI: **AI-Adversary Defence** (`aad.title`, help id `aad`) →
  **Ownership verification (public targets)** (`aad.own_title`, help id
  `aad.ownership`). Press **Create token (if missing)** (`aad.own_new_token`), publish
  the TXT record, then press **Check DNS TXT now** (`aad.own_verify`).
- CLI, from the `tools` folder:
  `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, then
  `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json`, and
  `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`
  to see whether one target is allowed.
- Output: `ownership/ownership-verification.json` in the engagement folder.

**2. What runs automatically.**

- *Email and DNS posture* (SPF, DMARC, DKIM common selectors, MTA-STS, DNSSEC) for the
  domains in `inScopeDomains`, at Tier 1. See `email-and-domain-security` for the
  details and the gaps.
- *Internet-open cloud firewall rules* (AWS security groups and Azure NSGs that allow
  `0.0.0.0/0` to management or database ports) come from the read-only cloud
  collectors, at Tier 2. See `cloud-control-plane-collection`.
- *Port and service discovery* of in-scope public targets is part of the normal
  assessment run once ownership is proven. Axoltek allows this at Tier 1 for owned
  targets, but this skill keeps the stricter rule above: get the human's explicit
  approval before pointing a scan at public addresses, and follow the cloud provider's
  testing policy.

**3. What is not automated.** Certificate-transparency discovery of forgotten portals
exists only as a gated library function with no built-in network client and no GUI or
CLI entry point; it is described in `cloud-control-plane-collection`. Passive DNS,
WHOIS, OSINT, TLS cipher review of the edge, WAF and bot-management review, and the
whole DDoS architecture review stay manual, as described in the sections above.

**Tier.** Ownership proof and passive review: Tier 1. Cloud collection: Tier 2
(credentialed). Active probing beyond the normal owned-target scan: Tier 2, approved
by a human. Any load or flood test: Prohibited.

**GUI path for the run.** **01 · Scope & Engagement** (`gui.card_scope`, help id
`scope`) → **02 · Execution Tier & Governance** (`gui.card_tier`, help id `tier`) →
**Run Security Assessment** (`gui.btn_run`) → results in
**04 · Deliverables & Executive Hub** (`gui.card_deliverables`, help id
`deliverables`).

**CLI for the run.** From the `tools` folder: `./easy-run.ps1 -Tier 1` (add
`-ScanProfile Quick` for a lighter first pass), then `./build-report.ps1 -EngagementDir
<engagement>` to rebuild the report.

**Where outputs land.** `ownership/ownership-verification.json`, `assets/inventory.json`
(discovered hosts and ports), `assets/email-domain-posture.json`, `findings/` (one
Markdown file per finding) and `report/posture-report.html`.

**How to verify.** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json`
lists each proof as `VALID` or `INVALID/EXPIRED`. A public target without a valid proof
is refused by the scan guard (the refusal shows in the run log). A refused target was
not assessed: never report it as "clean". Record the DDoS
review evidence (architecture diagrams, provider settings, runbooks) yourself under
`engagement/findings/`.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.

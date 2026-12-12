---
name: email-and-domain-security
description: >-
  Use to assess an owned organisation's anti-spoofing and anti-phishing email
  posture and domain hygiene through externally verifiable, non-intrusive DNS and
  record checks — SPF, DKIM, DMARC progression and alignment, MTA-STS, TLS-RPT,
  DNSSEC, optional BIMI, and lookalike-domain awareness. High value because
  attackers impersonate government agencies. Requires scope-and-authorization;
  obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Email and Domain Security

Attackers impersonate government agencies to phish the public and other
departments, so a domain that anyone can spoof is a direct risk to citizens and
partners. This skill assesses the agency's own email-authentication and
domain-hygiene posture using externally verifiable DNS and record lookups — no
mail is sent, and nothing is spoofed.

**Preconditions:** scope passed, in-scope domains and mail-sending services
listed in `engagement/scope.md`, and you operate under `safety-ruleset`. Reading
public DNS records and analysing published policy (SPF, DKIM, DMARC, MTA-STS,
TLS-RPT, DNSSEC, BIMI) is non-intrusive and Tier 1 (read-only, autonomous).
Sending test mail, spoofing, or any phishing-style test against third parties or
staff is Tier 2 at best and out of scope here — coordinate separately. Never
spoof or test against domains you do not own (Prohibited at every tier).

## Assess email authentication (SPF, DKIM, DMARC)

- **SPF.** Present, syntactically valid, and ending in a hard/soft fail — never
  `+all`. Check the record does not exceed the 10 DNS-lookup limit and that all
  legitimate senders are accounted for.
- **DKIM.** Signing configured for each sending service, with adequate key length
  (2048-bit RSA preferred over 1024) and keys rotated rather than stale.
- **DMARC.** The heart of anti-spoofing. Assess the policy honestly and push for
  progression: `p=none` is monitoring only, and the goal is enforcement at
  `p=quarantine` then `p=reject`. Confirm `rua`/`ruf` aggregate and forensic
  reporting is configured and monitored, and that SPF/DKIM alignment holds.

## Assess transport and domain hygiene

- **MTA-STS + TLS-RPT.** MTA-STS policy present and enforcing to require TLS on
  inbound mail, with TLS-RPT so delivery failures are reported.
- **DNSSEC.** Signed zones so resolution cannot be trivially tampered with; check
  the chain of trust validates.
- **BIMI (optional).** Where brand indicators are used, confirm they ride on a
  DMARC-enforced domain — BIMI without enforcement is meaningless.
- **Lookalike / typosquat awareness.** Note whether the agency monitors for
  registered lookalike and homoglyph domains that could impersonate it. Passive
  awareness only — do not probe or interact with third-party domains.

## Tooling

Team-run, illustrative and non-intrusive: `dig` / `nslookup` for record lookups,
`nuclei` DNS and email templates for repeatable posture checks, and public
DMARC/SPF/MX analysers. Record tool and version. These read published records;
they do not send mail, spoof, or test against third parties.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked domain), evidence (the published DNS record or analyser output, never
sent-mail output), business impact (agency can be impersonated to phish citizens
or staff), remediation (e.g. tighten SPF, add DKIM, progress DMARC to reject),
and framework refs — NZISM email; NZ PSR; CIS Control 9 (Email and Web Browser
Protections); NIST CSF 2.0 Protect. De-duplicate by root cause and mark
unverified items as `candidate` (plausible).

## Guardrails

- Non-intrusive by default: read public DNS and records only. No sending test
  mail, no spoofing, and no phishing-style tests against staff or third parties
  in this skill.
- Never probe, register, or interact with lookalike/third-party domains — note
  awareness only. Do not submit data to any discovered endpoint.
- Log lookups performed in `activity-log.md`, and treat anything sensitive per
  `safety-ruleset` (mask, never paste).
- Extends `external-exposure-and-ddos-resilience` (which also touches email
  posture at the perimeter); score via `risk-scoring`, benchmark via
  `maturity-benchmark`, and report to `engagement-orchestrator`.

## Run it with Axoltek

Axoltek runs the DNS part of this skill automatically on every assessment run, at
**Tier 1** (read-only public DNS lookups; no mail is sent and nothing is spoofed).

**What it checks.** For each domain in `scope.json` `inScopeDomains`: MX, SPF (tokenised,
follows `redirect=`, flags `+all`, `?all`, neutral and multiple records), DMARC (policy,
`pct` below 100 as partial enforcement, subdomain policy `sp=`), DKIM on a fixed list of
common selectors (`selector1`, `selector2`, `s1`, `s2`, `google`, `default`, `k1`, `mail`,
`mandrill`, `smtp`, `dkim`), the MTA-STS TXT record, and DNSSEC (DNSKEY in the zone
**and** a DS record at the parent).

**Not automated (do these by hand, as above).** TLS-RPT, the MTA-STS policy file over
HTTPS, BIMI, DKIM key length, DKIM on custom selectors, SMTP STARTTLS and open-relay
behaviour, and lookalike-domain awareness. "DKIM not detected" can simply mean the
domain uses a selector outside the list: confirm with the mail administrator before
reporting it as missing.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on
Linux/macOS).

1. In **01 · Scope & Engagement** (`gui.card_scope`, help id `scope`) choose the
   engagement. Its domains come from `inScopeDomains` in `scope.json` (set by a scope
   preset or by editing the file). The run summary lists them as
   **Public Domains (Email/DNS)** (`js.kv_domains`).
2. Press **Run Security Assessment** (`gui.btn_run`). The email check runs in the
   "Expanded Posture Discovery" phase.
3. Optional, Tier 2: in **02 · Execution Tier & Governance** (`gui.card_tier`, help id
   `tier`; task approval help id `tier.tasks`) approve task `T2-EMAIL-SPOOFCHECK-01`. It
   re-checks DMARC and SPF enforcement from the same DNS evidence and records a
   validation outcome. It does **not** send mail and does **not** test STARTTLS or open
   relay; its summary says so.
4. Read the results in **04 · Deliverables & Executive Hub** (`gui.card_deliverables`,
   help id `deliverables`). Map them with **Frameworks in the report** (`wiz.fw_title`,
   help id `frameworks`).

**CLI.** Run from the `tools` folder.

| Task | Command |
|---|---|
| Full guided run (includes the email check) | `./easy-run.ps1 -Tier 1` |
| Expanded discovery only (email, plus the other in-scope posture modules) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Tier 2 DMARC/SPF validation | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Rebuild the report | `./build-report.ps1 -EngagementDir <engagement>` |

**Where outputs land** (inside the engagement folder):

- `assets/email-domain-posture.json`: one record per assessed domain.
- `assets/email-domain-unassessed.json`: domains whose SPF or DMARC lookup **failed**.
  These are "not assessed", never a pass, and the report lists them as a coverage gap.
- `findings/F-NNNN.md`: findings such as missing or monitoring-only DMARC and
  permissive SPF, written by `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json`: the `T2-EMAIL-SPOOFCHECK-01` outcome, if run.
- `report/posture-report.html`: the rendered report.

**How to verify.** Open `assets/email-domain-posture.json` and compare one domain's
`spfRecord` and `dmarcRecord` with a manual `nslookup -type=TXT _dmarc.<domain>`. Check
`assets/email-domain-unassessed.json` before saying a domain is fine. The lookups use
Windows' `Resolve-DnsName`; on Linux or macOS, expect domains to land in the
"unassessed" file, and do the checks by hand with `dig`.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.

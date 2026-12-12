# Security Posture Assessment — Example Agency (SAMPLE)

| | |
|---|---|
| **Engagement** | SAMPLE-2026-Q3 internal posture assessment |
| **Assessment window** | 2026-08-03 – 2026-08-14 NZST |
| **Scope** | Internal 10.50.10.0/24, 10.50.20.0/24; on-prem AD corp.example.internal |
| **Authorized by** | J. Director, CISO |
| **Prepared by** | Internal security team |
| **Report date** | 2026-08-11 |
| **Classification** | IN CONFIDENCE — restrict access; do not commit to git |

> This is a FAKE, illustrative report to show the shape of the deliverable.

---

## 1. Executive summary

The environment is broadly functional but has a small number of serious, fixable
weaknesses that together could allow full domain compromise. The dominant theme is
**identity**: a reused local-admin password and widespread weak passwords — including
on administrator accounts — mean an attacker who phishes one laptop could plausibly
reach Domain Admin. None of this requires sophisticated tooling.

The good news: the top risks are cheap to fix, and doing so lifts several maturity
domains at once. Priority is MFA on privileged accounts, unique local-admin passwords
(LAPS), and retiring one end-of-life server.

**Findings at a glance**

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 0 |
| Low | 0 |
| Informational | 0 |

**Maturity at a glance** (0–5)

| Domain | Current | Target |
|---|---|---|
| Identity & Access | 1 | 3 |
| Network & Segmentation | 2 | 3 |
| Vulnerability & Patch Mgmt | 2 | 3 |
| Backup & Recovery | 3 | 4 |
| Governance & Policy | 3 | 4 |

**The five things that matter most**

1. Deploy phishing-resistant MFA, privileged accounts first (fixes exposure behind F-0002).
2. Deploy Windows LAPS to kill shared local-admin passwords (F-0001).
3. Force-reset all cracked passwords and block breached passwords (F-0002).
4. Retire or isolate the end-of-life server (F-0003).
5. Enforce tier-0 admin separation (clean source / PAWs).

---

## 2. Risk register (ranked)

| ID | Severity | Finding | Affected | Business impact | Remediation | Owner | Effort |
|---|---|---|---|---|---|---|---|
| F-0001 | Critical | Reused local-admin password → domain compromise | 6 servers | Full AD compromise | Windows LAPS; tier-0 separation | Platform | M |
| F-0002 | High | Weak/reused passwords incl. admins | 187/512 accts | Spray/stuffing likely | MFA; passphrases; block breached | Identity | M |
| F-0003 | High | EOL Windows Server 2012 R2 | 1 host | Permanent unpatchable exposure | Migrate or isolate | Apps | H |

---

## 3. Attack-path narratives

### Path A — laptop to domain
Phishing a user workstation yields a local-admin hash (F-0001). Because that password
is shared across six servers, the attacker moves laterally until landing on a host with
a cached Domain Admin session — and one Domain Admin used `Password1` (F-0002). Result:
full domain control. Every step uses a weakness above; none needs a zero-day.

---

## 4. Maturity scorecard & benchmark

**Framework coverage:** NZISM · NZ PSR · CIS Controls v8 · ASD Essential Eight · NIST CSF 2.0

**ASD Essential Eight (0–3):**

| Mitigation | Maturity |
|---|---|
| Restrict admin privileges | 1 |
| Multi-factor authentication | 1 |
| Patch operating systems | 2 |
| Regular backups | 3 |
| (others not assessed this round) | — |

**What "enterprise-grade" looks like:** MFA everywhere with phishing-resistant factors
for admins; no shared local-admin passwords; supported OS only; tier-0 isolation.

---

## 5. Remediation roadmap

**Now (0–30 days)**
- [ ] MFA on all privileged accounts — fixes exposure from F-0002 — Essential Eight MFA — effort: M
- [ ] Force-reset cracked accounts + enable breached-password blocking — F-0002 — CIS 5/6 — effort: L
- [ ] Deploy Windows LAPS — F-0001 — Essential Eight Restrict Admin — effort: M

**Next (1–3 months)**
- [ ] MFA for all remaining users; passphrase policy — F-0002 — effort: M
- [ ] Migrate the EOL server to a supported OS — F-0003 — effort: H

**Later (3–12 months)**
- [ ] Tier-0 admin model with privileged access workstations — effort: H

---

## 6. Scope & coverage statement

**Tested:** 10.50.10.0/24 and 10.50.20.0/24 (discovery, vuln scan, internal pentest,
patch/EOL); on-prem AD (admin review + authorized password audit).

**NOT tested / deferred:** 10.50.10.0/28 (network gear) and OT/10.50.99.0/24 — out of
scope by design. No WiFi, cloud, or external testing this round.

**Rules of engagement honoured:** no denial-of-service, no destructive actions, no data
exfiltration; the one credential-reuse validation was read-only and pre-approved.

---

## Appendices

- **A. Finding detail** — see `findings/F-0001…F-0003`.
- **B. Methodology** — scope → recon → assess → validate → report.
- **C. Tooling** — nmap 7.9x, SharpHound/BloodHound CE, hashcat (offline isolated host).
- **D. Evidence index** — under `engagement/evidence/`, masked.
- **E. Credential audit** — disclosure mode: **values** (approved by J. Director, CISO).
  Weak password values shown with frequency + privilege context, **not linked to
  usernames**; all cracked accounts reset before disclosure:

  | Password | Accounts | Notes |
  |---|---|---|
  | `Password1` | 14 | 2 Domain Admins |
  | `Winter2026!` | 11 | |
  | `Welcome1` | 9 | |
  | `Company@123` | 7 | 1 service account |
  | `Summer2025` | 6 | |

  *Under mode `masked` this table would be replaced by statistics only. Under `full`,
  identity-linked plaintext would be delivered as a separate encrypted annex to the
  reset team — never in this report.*

> Classification: IN CONFIDENCE. This report contains disclosed password values —
> restrict access and do not commit it to git.

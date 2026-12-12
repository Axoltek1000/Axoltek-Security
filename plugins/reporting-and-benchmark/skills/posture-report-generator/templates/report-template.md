# Security Posture Assessment — <Organisation>

| | |
|---|---|
| **Engagement** | <name / ref> |
| **Assessment window** | <start> – <end> |
| **Scope** | <internal ranges / external domains / cloud / identity / WiFi> |
| **Authorized by** | <name, role> |
| **Prepared by** | <team> |
| **Report date** | <date> |
| **Classification** | <e.g. IN CONFIDENCE / SENSITIVE — handle per agency policy> |
| **Credential disclosure** | <masked / values / full> — with masked or values, account names, SSIDs and hostnames are tokenized (ACCT-01, SSID-01, HOST-01) everywhere in this report |

> If any record is synthetic demo data, the report opens with: **DEMO DATA - NOT AN ASSESSMENT**.
> A dry run is written to a separate `*.dryrun.*` file and opens with: **DRY RUN - PLAN-ONLY OUTPUT**.

---

## 1. Executive summary

<Two or three short paragraphs, no jargon. Overall posture. Are we OK, honestly?>

**Findings at a glance**

| Severity | Count |
|---|---|
| 🔴 Critical | 0 |
| 🟠 High | 0 |
| 🟡 Medium | 0 |
| 🟢 Low | 0 |
| ⚪ Informational | 0 |

**Maturity at a glance** (indicative; score only domains with evidence from this engagement — every other domain is `Not assessed`, never a default number)

| Domain | Current | Target |
|---|---|---|
| Identity & Access | 0–5 or Not assessed | |
| Network & Segmentation | | |
| Vulnerability & Patch Mgmt | | |
| Endpoint & Device | | |
| Cloud & SaaS | | |
| External Exposure / DDoS & Bot | | |
| Logging, Detection & Response | | |
| Backup & Recovery | | |
| Governance & Policy | | |

**The five things that matter most**

1.
2.
3.
4.
5.

---

## 2. Risk register (ranked)

| ID | Severity | Status | CVSS (version) | KEV / EPSS / SSVC | Finding | Affected | Business impact | Remediation | Owner | Effort |
|---|---|---|---|---|---|---|---|---|---|---|
| F-0001 | 🔴 Critical | validated | 9.6 (v3.1) | not listed / 0.02 / Act | | | | | | |
| F-0002 | 🟠 High | candidate | n/a | not checked / not checked / not assessed | | | | | | |

Status is evidence-driven: **candidate** (raw tool signal or heuristic), **validated** (deterministic read-only observation), **confirmed** (analyst-confirmed). Never inflate candidate to confirmed. State the CVSS version for every score; write `n/a` rather than guessing a score from severity. One row per check per asset: never merge hosts under one title.

Escape every value taken from tool output (hostnames, SSIDs, URLs, template text) so it cannot inject Markdown or HTML.

---

## 3. Attack-path narratives

### Path A — <name>
<Plain-language chain: entry → pivot → impact. Reference the finding IDs it links.>

> Any AI-generated narrative must be produced for THIS engagement run, labelled **AI-generated (provider, model, date) — not verified by the assessor**, and quoted as plain text (no raw HTML, links or images).

---

## 4. Maturity scorecard & benchmark

**Framework coverage:** NZISM · NZ PSR · CIS Controls v8 (IG_) · ASD Essential Eight · NIST CSF 2.0

**ASD Essential Eight (0–3, indicative):** write `Not assessed` for any mitigation without evidence from this engagement — never a default level.

| Mitigation | Maturity |
|---|---|
| Application control | |
| Patch applications | |
| Configure MS Office macros | |
| User application hardening | |
| Restrict admin privileges | |
| Patch operating systems | |
| Multi-factor authentication | |
| Regular backups | |

**What "enterprise-grade" looks like for the weakest domains:** <target-state statements>

---

## 5. Remediation roadmap

**Now (0–30 days)** — emergency / quick wins
- [ ] <action> — fixes F-____ — <framework ref> — effort: <L/M/H>

**Next (1–3 months)**
- [ ]

**Later (3–12 months)**
- [ ]

---

## 6. Scope & coverage statement

**Tested:** <asset classes actually assessed>

**NOT tested / deferred (and why):** <be explicit — this protects everyone>

**Not attributed to the client:** <observations of the assessor's own machine (e.g. local listeners) unless that host is declared in scope>

**Report completeness:** <any input or section that failed to load — say so explicitly instead of omitting the section>

**Rules of engagement honoured:** no denial-of-service, no destructive actions,
no data exfiltration; intrusive validation performed only with recorded approval.

---

## Appendices

- **A. Finding detail** — full per-finding write-ups (from `engagement/findings/`).
- **B. Methodology** — phases, standards referenced.
- **C. Tooling** — tools and versions used.
- **D. Evidence index** — secrets/PII masked per the disclosure policy.
- **E. Credential audit** — disclosure mode: `<masked | values | full>`.
  - *masked*: statistics only.
  - *values*: weak password values + frequency/privilege context, NOT linked to
    identities. Example row: `Password1 — 14 accounts (2 Domain Admins); Winter2026! — 9`.
  - *full*: identity-linked plaintext is delivered as a SEPARATE encrypted annex to
    the reset team only — never in this document. Approved by: `<name>`.

> Classification: this report is `<IN CONFIDENCE / SENSITIVE>`. Any report above
> `masked` is sensitive — restrict access and do not commit it to git.

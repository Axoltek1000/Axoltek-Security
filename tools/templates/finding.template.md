id:            F-0000
title:         (short, specific — what is wrong, in one line)
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          computed score + vector string with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H) or 9.3  (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        what is affected (masked counts / hosts / accounts)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational  (evidence-driven: automation writes candidate or validated; only an analyst writes confirmed)
check_id:      stable check identifier (e.g. ad-kerberoasting-exposure); with asset_key it is the de-duplication and retest key
asset_key:     the one asset this finding is about (e.g. 192.0.2.10, domain:corp.example, wifi:SSID)
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (masked; per disclosure policy)
attack_path:   how it could be abused; what it chains with
mitre_attack:  MITRE ATT&CK tactic & technique IDs (e.g. T1557.001 LLMNR/NBT-NS Poisoning, T1021.002 SMB/Windows Admin Shares)
business_impact: what it means for the organisation, in plain language
remediation:   concrete, owner-ready fix
detection_engineering: Purple-team Blue/SIEM/EDR telemetry & Sigma detection recommendations to spot exploitation while fixing
verification_steps: safe, read-only command or check for engineers to confirm remediation succeeded
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / NZ PSR / CIS v8 / Essential Eight / NIST CSF
# Each value must stay on ONE line: a line that starts with "key:" is always read as a new field.
# synthetic: true marks demo data; such findings are ignored unless the engagement is a demo.

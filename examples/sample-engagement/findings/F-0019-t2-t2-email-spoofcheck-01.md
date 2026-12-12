id:              F-0019
title:           [Tier-2 6. Email & Public Domain] SMTP STARTTLS, open-relay refusal & DMARC/SPF alignment validation
severity:        High
cvss:            7.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Verified domain anti-spoofing enforcement (DMARC reject/quarantine gap=True).
evidence:        engagement/assets/tier23-validation-results.json (T2-EMAIL-SPOOFCHECK-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-EMAIL-SPOOFCHECK-01) confirmed a hardening or detection telemetry gap in 6. Email & Public Domain.
mitre_attack:    T1566.002 (Spearphishing Link), T1586.002 (Email Accounts)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Enforce DMARC p=reject, SPF -all, DKIM 2048-bit signing, and publish MTA-STS + TLS-RPT DNS records.
detection_engineering: Monitor DMARC RUA aggregate XML reports and inbound mail gateway header-alignment failures.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-EMAIL-SPOOFCHECK-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  CIS Controls v8 9.5; NIST CSF 2.0 PR.PS-05; NZISM 16.4


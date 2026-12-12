id:              F-0017
title:           [Tier-2 3. Non-Human Identities (NHI) & OAuth] Non-Human Identity (NHI), Service Principal & OAuth consent scope validation
severity:        High
cvss:            7.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Audited non-human service accounts and OAuth app grants (Legacy SPN user accounts=2).
evidence:        engagement/assets/tier23-validation-results.json (T2-NHI-OAUTH-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-NHI-OAUTH-01) confirmed a hardening or detection telemetry gap in 3. Non-Human Identities (NHI) & OAuth.
mitre_attack:    T1528 (Steal Application Access Token), T1098.001 (Additional Cloud Credentials)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Migrate legacy service accounts to gMSA/dMSA, replace static cloud keys with OIDC Workload Identity Federation, and disable user OAuth app consent.
detection_engineering: Alert on Entra AuditLogs 'Consent to application' and anomalous Service Principal sign-ins from unfamiliar ASNs.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-NHI-OAUTH-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  OWASP NHI Top 10 (2025) NHI1, NHI5; CIS Controls v8 5.3, 6.8; CISA SCuBA


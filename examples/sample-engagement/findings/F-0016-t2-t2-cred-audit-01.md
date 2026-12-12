id:              F-0016
title:           [Tier-2 2. Identity (AD & Entra)] Password policy & offline credential resilience validation
severity:        High
cvss:            7.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Validated minimum password length policy (Detected=0 chars; Benchmark=14+ chars) and offline hash audit readiness.
evidence:        engagement/assets/tier23-validation-results.json (T2-CRED-AUDIT-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-CRED-AUDIT-01) confirmed a hardening or detection telemetry gap in 2. Identity (AD & Entra).
mitre_attack:    T1110.002 (Password Cracking), T1110.003 (Password Spraying)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Enforce 14+ character passphrases via Fine-Grained Password Policy, deploy Entra Password Protection banned-password lists, and require FIDO2 MFA.
detection_engineering: Monitor Event ID 4625 (failed logons) and 4771 (Kerberos pre-auth failed) for password spraying patterns.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-CRED-AUDIT-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  CIS Controls v8 5.2; NIST SP 800-63B; ASD Essential Eight


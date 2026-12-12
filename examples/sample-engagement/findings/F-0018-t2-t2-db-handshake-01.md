id:              F-0018
title:           [Tier-2 4. Databases & DSPM] Safe read-only database listener handshake & unauthenticated access check
severity:        High
cvss:            7.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Tested database ports on 10.50.30.15 (MSSQL 1433=False, Postgres 5432=False, Redis 6379=False, Asset DB listeners=2).
evidence:        engagement/assets/tier23-validation-results.json (T2-DB-HANDSHAKE-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-DB-HANDSHAKE-01) confirmed a hardening or detection telemetry gap in 4. Databases & DSPM.
mitre_attack:    T1213 (Data from Information Repositories), T1190 (Exploit Public-Facing Application)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Bind local databases to 127.0.0.1, restrict network DBs to dedicated database VLANs with mTLS/TLS 1.3, and require Redis ACLs / Entra authentication.
detection_engineering: Configure DAM/SIEM alerts for unauthenticated handshake attempts or connections from non-application tier IP addresses.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-DB-HANDSHAKE-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  CIS Controls v8 3.3, 3.10; NIST CSF 2.0 PR.DS-01, PR.DS-02


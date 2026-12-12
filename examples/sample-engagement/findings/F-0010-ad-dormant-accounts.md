id:              F-0010
title:           Dormant user accounts active in directory (>90 days inactive: 14 accounts)
severity:        Medium
cvss:            5.3  (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)
workstream:      identity
assets:          Domain CORP.EXAMPLE.INTERNAL (14 account(s): jdoe_contractor, tstark_temp, bwayne_consultant, msmith_former, svc_legacy_sql)
status:          confirmed
description:     Identified 14 enabled user accounts that have not authenticated in over 90 days. Stale and unmonitored accounts (e.g. from former employees or abandoned contractors) are prime targets for password spraying and persistence.
evidence:        engagement/assets/ad-identity-posture.json
attack_path:     Attacker sprays breached credentials -> compromises dormant account -> uses unmonitored account for persistent reconnaissance and lateral movement.
mitre_attack:    T1078.002 (Valid Accounts: Domain Accounts)
business_impact: Unmonitored user accounts bypass leavers' processes and provide covert persistence.
remediation:     Implement an automated deprovisioning workflow that disables accounts inactive for over 90 days and removes them after 180 days; review all flagged dormant accounts and disable immediately.
detection_engineering: Alert in SIEM on any successful authentication (Event ID 4624) from an account previously tagged as dormant or inactive.
verification_steps: Run an AD search for enabled user accounts where lastLogonTimestamp < 90 days ago and verify the count returns zero.
owner:           Identity & Access Team
effort:          Low
framework_refs:  CIS Controls v8 5.3; NIST CSF 2.0 PR.AA-03; ASD Essential Eight


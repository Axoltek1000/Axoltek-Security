id:              F-0011
title:           Active Directory accounts configured with non-expiring passwords (8 accounts)
severity:        Medium
cvss:            4.8  (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)
workstream:      identity
assets:          Domain CORP.EXAMPLE.INTERNAL (8 accounts)
status:          confirmed
description:     Found 8 active accounts with the 'DONT_EXPIRE_PASSWORD' UserAccountControl flag set, bypassing standard domain password expiration and rotation policies.
evidence:        engagement/assets/ad-identity-posture.json
attack_path:     Credential compromised in historic breach remains valid indefinitely without rotation.
mitre_attack:    T1078 (Valid Accounts)
business_impact: Compromised passwords remain permanently active until manually detected.
remediation:     Audit all accounts with DONT_EXPIRE_PASSWORD; remove the flag for human users and convert service accounts to gMSA or enforce periodic credential rotation with Entra Password Protection.
detection_engineering: Monitor Windows Security Event ID 4738 (User Account Changed) where UserAccountControl includes DONT_EXPIRE_PASSWORD.
verification_steps: Verify that no interactive human accounts have the DONT_EXPIRE_PASSWORD flag enabled.
owner:           Identity & Access Team
effort:          Low
framework_refs:  CIS Controls v8 5.2; NIST CSF 2.0 PR.AA-01


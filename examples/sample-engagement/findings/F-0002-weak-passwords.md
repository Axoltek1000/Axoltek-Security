id:              F-0002
title:           Weak and reused passwords widespread, including privileged accounts
severity:        High
cvss:            8.1  (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)
workstream:      identity
assets:          corp.example.internal — 512 enabled accounts audited (Tier 2, approved)
status:          confirmed
description:     Offline audit of an authorized NTDS extract cracked 187 of 512 passwords (37%) within 8 hours, including 3 privileged accounts. Heavy reuse of a small set of predictable passwords.
evidence:        Aggregate crack statistics; resets scheduled for all cracked accounts before this disclosure (per scope.reporting.requireResetBeforeDisclosure).
mitre_attack:    T1078.003 (Valid Accounts: Local Accounts), T1550.002 (Pass the Hash), T1021.002 (SMB/Windows Admin Shares)
business_impact: Predictable/reused passwords — especially on admin accounts — make password spraying and credential stuffing highly likely to succeed, undermining every other control. Seeing that even Domain Admins used "Password1" is the clearest possible case for MFA + a passphrase policy.
remediation:     Enforce phishing-resistant MFA on all accounts (priority: privileged); move to long passphrases; block breached passwords (e.g. Azure AD Password Protection / on-prem agent); use gMSA for service accounts; force reset of all cracked accounts (done/scheduled).
detection_engineering: Alert on Windows Security Event ID 4624 (LogonType=3, NTLM) using the built-in Administrator RID (-500) across multiple hosts within 10 minutes; monitor Event ID 4648 (explicit credentials) and LAPS operational logs (Event ID 10003/10004).
verification_steps: Confirm Conditional Access policy requiring phishing-resistant MFA (FIDO2/Windows Hello) is in 'On' state for all administrative roles and verify Entra Password Protection is enforcing custom banned password lists on-prem.
owner:           Identity & Access Team
effort:          Medium
framework_refs:  Essential Eight "Multi-factor authentication"; CIS Controls 5 & 6; NZISM authentication; NIST SP 800-63B
breached:        63 passwords matched HIBP Pwned Passwords (checked via k-anonymity prefix)
top_weak_passwords: - "Password1"    -> 14 accounts  (2 of them Domain Admins) - "Winter2026!"  -> 11 accounts - "Welcome1"     ->  9 accounts - "Company@123"  ->  7 accounts  (1 service account) - "Summer2025"   ->  6 accounts
patterns:        season+year, company-name+digits, keyboard walks; 41% reuse across 2+ accounts


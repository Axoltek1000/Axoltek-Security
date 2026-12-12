id:              F-0001
title:           Local administrator password reused across servers enables domain compromise
severity:        Critical
cvss:            8.8  (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
workstream:      identity
assets:          6 servers in 10.50.20.0/24 share one local admin password (masked)
status:          confirmed
description:     The same local Administrator password is set on multiple servers (no LAPS). A single compromised host yields that credential, which then authenticates to the others, and one of them caches a Domain Admin session.
evidence:        engagement/evidence/ (masked); read-only proof only — pass-the-hash reuse demonstrated to one additional host with approval, no data touched.
attack_path:     Phish a workstation -> local admin hash -> lateral to server -> DA token harvested -> domain compromise. Chains with F-0002 (weak DA password).
mitre_attack:    T1078.003 (Valid Accounts: Local Accounts), T1550.002 (Pass the Hash), T1021.002 (SMB/Windows Admin Shares)
business_impact: Full Active Directory compromise — attacker could control all systems, data, and identities. This is the single highest risk in the estate.
remediation:     Deploy Windows LAPS (unique local admin password per host); restrict tier-0 logon; enforce authentication policy silos for Domain Admins.
detection_engineering: Alert on Windows Security Event ID 4624 (LogonType=3, NTLM) using the built-in Administrator RID (-500) across multiple hosts within 10 minutes; monitor Event ID 4648 (explicit credentials) and LAPS operational logs (Event ID 10003/10004).
verification_steps: Run 'Get-LapsADPassword' (read-only audit check) or verify msLAPS-PasswordExpirationTime attribute is populated on all in-scope computer objects in AD; confirm Event ID 4624 NTLM logons with RID-500 drop to zero.
owner:           Identity & Access Team
effort:          Medium
framework_refs:  Essential Eight "Restrict administrative privileges"; CIS Controls 5 & 6; NZISM access control; NIST CSF 2.0 Protect


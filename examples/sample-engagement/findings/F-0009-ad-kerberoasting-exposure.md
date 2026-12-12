id:              F-0009
title:           Active Directory accounts with SPNs exposed to offline Kerberoasting (2 accounts)
severity:        High
cvss:            7.4  (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)
workstream:      identity
assets:          Domain CORP.EXAMPLE.INTERNAL (2 account(s): svc-sql-reporting (MSSQLSvc/db01.corp.example.internal:1433), svc-backup (BackupSvc/bkp01.corp.example.internal))
status:          confirmed
description:     Found 2 standard/service user accounts with Service Principal Names (SPN) registered. Any authenticated domain user can request a Kerberos TGS service ticket for these accounts and extract the ticket offline to crack the plaintext service account password.
evidence:        engagement/assets/ad-identity-posture.json
attack_path:     Low-privilege domain user requests TGS ticket for SPN -> exports ticket hash with Mimikatz/Rubeus -> performs offline GPU hashcat cracking to obtain cleartext service password.
mitre_attack:    T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)
business_impact: Enables unprivileged internal users or compromised workstations to crack service account passwords and escalate to administrative access.
remediation:     Migrate interactive user accounts running services to Group Managed Service Accounts (gMSA) with automated 120-character password rotation; for accounts where gMSA is unsupported, enforce 30+ character random passphrases and AES-256 Kerberos encryption.
detection_engineering: Monitor Windows Event ID 4769 (Kerberos Ticket Request) where TicketOptions = 0x40810000 and TicketEncryptionType = 0x17 (RC4-HMAC); alert on single user accounts requesting multiple service tickets within seconds.
verification_steps: Query Active Directory for user accounts with servicePrincipalName and confirm target service accounts have migrated to gMSA or report encryption type AES256.
owner:           Identity & Access Team
effort:          Medium
framework_refs:  ASD Essential Eight Restrict Admin; CIS Controls v8 5.2, 5.4; NIST CSF 2.0 PR.AA-01


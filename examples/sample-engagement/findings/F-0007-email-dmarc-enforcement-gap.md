id:              F-0007
title:           Email anti-spoofing deficiency: domain corp.example.internal lacks enforcing DMARC policy
severity:        High
cvss:            7.5  (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N)
workstream:      cloud
assets:          Domain corp.example.internal (DMARC: missing)
status:          confirmed
description:     The primary domain corp.example.internal lacks an enforcing DMARC policy (no DMARC record is published). Without 'p=quarantine' or 'p=reject', receiving mail gateways will accept spoofed emails sent by external threat actors impersonating the organisation's executives, staff, or brand.
evidence:        engagement/assets/email-domain-posture.json (DNS TXT _dmarc.corp.example.internal)
attack_path:     Threat actor registers lookalike or directly spoofs @corp.example.internal -> sends convincing phishing/invoice-fraud emails to employees, clients, or citizens without rejection.
mitre_attack:    T1566.002 (Phishing: Spearphishing Link), T1586.002 (Compromise Accounts: Email Accounts)
business_impact: Enables high-credibility executive impersonation, wire-fraud redirection, and brand reputational damage.
remediation:     Publish an enforcing DMARC TXT record at '_dmarc.corp.example.internal' progressing from 'v=DMARC1; p=quarantine; rua=mailto:dmarc-rua@corp.example.internal' to 'p=reject'; ensure SPF and DKIM signing are aligned across all authorized sending relays (M365, Google Workspace, CRM).
detection_engineering: Aggregate and monitor DMARC XML reports (RUA) for unauthorized sending IP sources attempting to spoof the domain; configure mail gateway alerts for SPF/DMARC alignment failures.
verification_steps: Run 'Resolve-DnsName -Name _dmarc.corp.example.internal -Type TXT' and verify the record returns 'v=DMARC1' with 'p=quarantine' or 'p=reject'.
owner:           Cloud & Messaging Team
effort:          Low
framework_refs:  CIS Controls v8 9.5; NIST CSF 2.0 PR.PS-05; ASD Essential Eight; NZISM 16.4


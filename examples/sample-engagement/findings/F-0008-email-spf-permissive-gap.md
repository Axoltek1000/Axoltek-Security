id:              F-0008
title:           Insecure or missing SPF record on domain corp.example.internal
severity:        High
cvss:            7.2  (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N)
workstream:      cloud
assets:          Domain corp.example.internal (SPF: insecure (+all))
status:          confirmed
description:     The domain corp.example.internal either has no published Sender Policy Framework (SPF) record or terminates with an overly permissive directive (such as '+all' or '?all'), allowing unauthorized internet servers to transmit email claiming to originate from the domain.
evidence:        engagement/assets/email-domain-posture.json
attack_path:     Attacker connects to recipient SMTP server -> sends mail HELO/MAIL FROM: executive@corp.example.internal -> recipient accepts mail due to permissive SPF.
mitre_attack:    T1586.002 (Email Accounts), T1566 (Phishing)
business_impact: Direct email forgery and spoofing against business partners and internal staff.
remediation:     Publish an explicit SPF TXT record at 'corp.example.internal' listing authorized mail relays and ending with a hardfail '-all' or softfail '~all'; ensure DNS lookup count does not exceed the RFC limit of 10.
detection_engineering: Monitor inbound email security gateway logs for SPF validation results (Received-SPF: fail).
verification_steps: Run 'Resolve-DnsName -Name corp.example.internal -Type TXT' and confirm the v=spf1 record ends with '~all' or '-all'.
owner:           Cloud & Messaging Team
effort:          Low
framework_refs:  CIS Controls v8 9.5; NIST CSF 2.0 PR.PS-05; NZISM 16.3


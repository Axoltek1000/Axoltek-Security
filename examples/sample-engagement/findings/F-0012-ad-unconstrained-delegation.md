id:              F-0012
title:           CRITICAL: Unconstrained Kerberos delegation configured on domain accounts (1 accounts)
severity:        Critical
cvss:            8.8  (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N)
workstream:      identity
assets:          Domain CORP.EXAMPLE.INTERNAL (1 account(s): APP-SRV-01$)
status:          confirmed
description:     Identified domain computer/user accounts configured with Unconstrained Delegation (TRUSTED_FOR_DELEGATION). When any privileged user or Domain Admin connects to an unconstrained host, their full Ticket Granting Ticket (TGT) is stored in LSASS memory, allowing the server to impersonate them to any service in the entire forest.
evidence:        engagement/assets/ad-identity-posture.json
attack_path:     Compromise unconstrained host -> wait for or coerce Domain Admin connection (e.g. PrinterBug/PetitPotam) -> harvest DA TGT from LSASS -> full domain compromise.
mitre_attack:    T1558.001 (Steal or Forge Kerberos Tickets), T1078.002 (Domain Accounts)
business_impact: Catastrophic Active Directory forest takeover from a single compromised host.
remediation:     Remove unconstrained delegation immediately from all non-Domain Controller accounts; convert required delegations to Resource-Based Constrained Delegation (RBCD) and enable 'Account is sensitive and cannot be delegated' on all Tier-0/privileged accounts.
detection_engineering: Alert on Kerberos TGS requests with unconstrained delegation flags and monitor LSASS credential dumping on unconstrained hosts.
verification_steps: Verify zero non-DC accounts possess the TRUSTED_FOR_DELEGATION flag in Active Directory.
owner:           Identity & Access Team
effort:          Medium
framework_refs:  ASD Essential Eight Restrict Admin; CIS Controls v8 5.4; NIST CSF 2.0 PR.AA-05


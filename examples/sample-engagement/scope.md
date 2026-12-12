# Engagement Scope  (SAMPLE — fake data)

Engagement name / ref:   SAMPLE-2026-Q3 internal posture assessment
Authorized by (name, role):   J. Director, CISO        Date signed:  2026-07-28
Testing window (start – end, TZ):   2026-08-03 18:00 – 2026-08-14 06:00 NZST
Change-freeze / blackout windows:   weekdays 06:00–18:00 (business hours)

## In scope
- Internal ranges (CIDR):   10.50.10.0/24, 10.50.20.0/24
- External domains / IPs:   (none this round)
- Cloud accounts / subscriptions / projects:   (none this round)
- Identity tenants (AD forest, Entra tenant IDs):   corp.example.internal (on-prem AD)
- WiFi SSIDs / sites:   (none this round)

## Explicitly OUT of scope
- 10.50.10.0/28 (core network gear — fragile)
- ot.example.internal and 10.50.99.0/24 (OT/SCADA — never actively scan)
- All business-hours testing (change-freeze)

## Constraints
- Max scan rate / intensity:   800 pps, safe/non-intrusive checks only
- Prohibited actions (see safety-ruleset):   no DoS, no exploitation without approval
- Production systems requiring read-only-only treatment:   file servers, DCs
- Data handling rules for any credentials / PII discovered:   mask by default; see below

## Reporting & disclosure
- Credential disclosure mode:   values   (weak password values shown, NOT linked to identities)
- Report classification:   IN CONFIDENCE
- Disclosure approved by:   J. Director, CISO
- Force password reset before disclosing values:   yes

## Contacts & escalation
- Engagement lead:   A. Assessor   (Teams / +64 …)
- SOC / blue team:   soc@example.internal
- Network / cloud ops on-call:   netops on-call
- Stop-test signal + who can issue it:   drop a STOP file in engagement/; SOC or lead can issue

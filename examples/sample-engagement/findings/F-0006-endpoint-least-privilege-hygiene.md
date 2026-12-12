id:              F-0006
title:           Endpoint privilege & credential hygiene (daily admin context and min password length)
severity:        Low
cvss:            4.4  (AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N)
workstream:      identity
assets:          EXAMPLE-PC
status:          confirmed
description:     The interactive daily-use session runs in the local Administrators group and/or the local SAM minimum password length is set to 0. Operating daily tasks (browsing, email, developer tooling) as a local administrator increases the blast radius of any user-space compromise.
evidence:        engagement/assets/host-posture.json
attack_path:     Malicious attachment or supply-chain package executes in user context -> inherits administrative token or bypasses UAC -> disables security controls or dumps credential store.
mitre_attack:    T1078.003 (Valid Accounts: Local Accounts), T1548.002 (Bypass User Account Control)
business_impact: Any workstation malware immediately gains system-level persistence rather than being contained to an unprivileged user profile.
remediation:     Separate daily-use standard accounts from dedicated local elevation accounts; set local minimum password length to 14+ characters ('net accounts /minpwlen:14'); enforce Windows Hello PIN/biometrics and enable Wi-Fi MAC address randomization.
detection_engineering: Monitor Windows Event ID 4688 (Process Creation with TokenElevationType = 2/Full) and alert on unexpected administrative tools spawned from browsers or office applications.
verification_steps: Run 'whoami /groups' in the daily user session to verify Builtin\Administrators is not enabled, and run 'net accounts' to confirm Minimum password length >= 14.
owner:           Identity & Endpoint Team
effort:          Low
framework_refs:  ASD Essential Eight Restrict Administrative Privileges; CIS Controls v8 5.2, 5.4; NIST CSF 2.0 PR.AA-05


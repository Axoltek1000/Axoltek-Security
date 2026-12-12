id:              F-0020
title:           [Tier-2 9. Endpoints & Host Hardening] Local Windows service path & privilege boundary validation
severity:        Medium
cvss:            5.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Audited all local Win32 service binary paths for unquoted spaces (Unquoted paths found=1).
evidence:        engagement/assets/tier23-validation-results.json (T2-HOST-PRIVESC-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-HOST-PRIVESC-01) confirmed a hardening or detection telemetry gap in 9. Endpoints & Host Hardening.
mitre_attack:    T1574.009 (Hijack Execution Flow: Path Interception by Unquoted Path)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Enclose all Windows service ImagePath registry entries containing spaces in double quotes and enforce WDAC/AppLocker executable allowlisting.
detection_engineering: Alert on Windows Event ID 7045 (New Service Installed) and Event ID 4688 from non-standard directories.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-HOST-PRIVESC-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  CIS Microsoft Windows Benchmark; ASD Essential Eight Application Control


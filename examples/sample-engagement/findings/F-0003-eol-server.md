id:              F-0003
title:           End-of-life Windows Server 2012 R2 running an internet-reachable service
severity:        High
cvss:            7.5  (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
workstream:      patch
assets:          1 host (10.50.20.40, masked) — Windows Server 2012 R2 (EOL Oct 2023)
status:          confirmed
description:     An unsupported OS past end-of-life receives no security updates. It hosts a legacy line-of-business web service reachable from the user network.
evidence:        engagement/assets/services_10_50_20_40.txt (version banner + EOL date).
attack_path:     Any future vulnerability in this OS/service will never be patched; an attacker on the user network could exploit it as a foothold (see internal-network-pentest segmentation finding).
mitre_attack:    T1190 (Exploit Public-Facing Application), T1210 (Exploitation of Remote Services)
business_impact: Permanent, growing exposure — the risk only increases with time. Cannot be remediated by patching; needs replacement or isolation.
remediation:     Migrate the service to a supported OS; if not immediately possible, isolate the host in a restricted segment with strict allow-listing and heightened monitoring, and record a time-boxed risk acceptance.
detection_engineering: Place high-sensitivity EDR behavioral policies on legacy hosts; alert on any new service creation (Event ID 7045), scheduled task registration (Event ID 4698), or outbound connections from the legacy server to internal subnets.
verification_steps: Run 'Get-ADComputer -Filter * -Properties OperatingSystem' and confirm zero active computer objects report EOL OS versions, or verify firewall ACLs block all non-essential ports to the isolated VLAN.
owner:           Platform Security
effort:          High
framework_refs:  Essential Eight "Patch operating systems"; CIS Control 7; NZISM patching; NIST CSF 2.0 Identify/Protect


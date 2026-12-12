id:              F-0022
title:           OpenSSH version banner on 10.50.20.15 suggests CVE-2024-6387 (regreSSHion)
severity:        High
cvss:            8.1  (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H)
cve:             CVE-2024-6387
check_id:        cve-on-host
asset_key:       10.50.20.15:CVE-2024-6387
confidence:      potential
match_source:    nvd-banner
workstream:      patch
assets:          1 host (10.50.20.15)
status:          candidate
description:     SAMPLE. The SSH service banner reports an OpenSSH version that is listed as affected. A banner alone cannot show whether the distribution has back-ported the fix.
evidence:        engagement/assets/inventory.json (nmap -sV service banner)
remediation:     Confirm the installed package version with a signed-in, read-only check; update OpenSSH if the fix is missing.
owner:           Platform Security
effort:          Low

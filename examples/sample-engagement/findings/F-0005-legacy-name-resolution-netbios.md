id:              F-0005
title:           Legacy name resolution (NetBIOS-over-TCP/IP / LLMNR) enabled on active adapter
severity:        Medium
cvss:            5.3  (AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N)
workstream:      host
assets:          EXAMPLE-PC (127.0.0.1)
status:          confirmed
description:     NetBIOS-over-TCP/IP (NBT-NS) is enabled on the active network interface while SMB (139/445) is listening. When DNS fails to resolve a hostname, Windows falls back to unauthenticated broadcast protocols (LLMNR/NBT-NS), which any host on the same subnet can spoof to capture NTLMv2 challenge-response hashes.
evidence:        engagement/assets/host-posture.json
attack_path:     Attacker on local subnet runs passive poisoner -> responds to broadcast name query from EXAMPLE-PC -> captures NetNTLMv2 hash for offline cracking or relay.
mitre_attack:    T1557.001 (Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay)
business_impact: Enables silent credential harvesting and potential lateral movement across any flat network segment.
remediation:     Disable NetBIOS-over-TCP/IP on all network adapters (set TcpipNetbiosOptions = 2 via DHCP option or WMI/Group Policy) and disable Multicast Name Resolution (LLMNR) via HKLM\Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0.
detection_engineering: Monitor UDP 137 (NBT-NS) and UDP 5355 (LLMNR) traffic for single hosts sending excessive responses; deploy a canary hostname check or monitor Windows Event ID 4697/4624 for unexpected NTLM relay activity.
verification_steps: Run 'Get-CimInstance Win32_NetworkAdapterConfiguration -Filter IPEnabled=TRUE | Select-Object Description, TcpipNetbiosOptions' and confirm TcpipNetbiosOptions equals 2 (Disabled).
owner:           Endpoint Engineering
effort:          Low
framework_refs:  CIS Controls v8 4.8; ASD Essential Eight Harden Configuration; NIST CSF 2.0 PR.PS-01


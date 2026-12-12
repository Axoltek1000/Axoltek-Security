id:              F-0004
title:           System disk encryption (BitLocker / Device Encryption) unconfirmed or off
severity:        Medium
cvss:            6.2  (AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)
workstream:      host
assets:          EXAMPLE-PC (System volume C:)
status:          confirmed
description:     Full-volume encryption on the operating system drive (C:) is not confirmed active. Locally cached credentials, browser sessions, and DPAPI-protected developer tokens rely on full-disk encryption to remain confidential if the physical device is lost or stolen.
evidence:        engagement/assets/host-posture.json
attack_path:     Physical theft or unauthorized access to powered-off endpoint -> offline mounting of unencrypted NTFS volume -> extraction of SAM/SYSTEM hives and DPAPI master keys.
mitre_attack:    T1005 (Data from Local System), T1555.004 (Windows Credential Manager)
business_impact: Physical loss of the laptop or workstation exposes all local files, cached cloud/developer tokens, and offline account hashes.
remediation:     Verify TPM 2.0 readiness ('Get-Tpm' in an elevated shell), enable BitLocker or Windows Device Encryption with XTS-AES-256 on all fixed drives, and escrow recovery keys to Entra ID / Active Directory or your secure vault.
detection_engineering: Track BitLocker encryption compliance via MDM/Intune or SIEM endpoint inventory; alert if any enrolled endpoint reports ProtectionStatus = Off or Suspended.
verification_steps: Run 'Get-BitLockerVolume -MountPoint C:' in an elevated PowerShell prompt and verify VolumeStatus is 'FullyEncrypted' and ProtectionStatus is 'On'.
owner:           Endpoint Engineering
effort:          Low
framework_refs:  CIS Controls v8 3.6; NIST CSF 2.0 PR.DS-01; NZISM 12.6


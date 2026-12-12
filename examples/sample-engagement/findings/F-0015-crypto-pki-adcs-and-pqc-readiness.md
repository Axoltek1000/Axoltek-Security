id:              F-0015
title:           Cryptographic agility, internal PKI (ADCS) template hygiene & Post-Quantum (PQC) readiness gaps
severity:        High
cvss:            7.4  (AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N)
workstream:      crypto
assets:          Enterprise PKI / Schannel TLS / SMB Transport (PQC Hybrid KEM: False, SMB Encryption: False)
status:          confirmed
description:     The environment exhibits cryptographic lifecycle and Post-Quantum Cryptography (PQC) readiness gaps, including missing hybrid post-quantum key exchange (NIST FIPS 203 ML-KEM / X25519MLKEM768) against Harvest-Now-Decrypt-Later (HNDL) threats, unencrypted SMB transport, or over-permissive Active Directory Certificate Services (ADCS ESC1-ESC8) enrollment templates.
evidence:        engagement/assets/crypto-pqc-posture.json
attack_path:     Internal attacker abuses ADCS ESC1 template (ENROLLEE_SUPPLIES_SUBJECT) to request a Domain Admin certificate -> authenticates via PKINIT to obtain DA TGT; or nation-state adversary captures classical ECDH/RSA TLS traffic for offline quantum decryption (HNDL).
mitre_attack:    T1649 (Steal or Forge Authentication Certificates), T1557 (Adversary-in-the-Middle), T1040 (Network Sniffing)
business_impact: Misconfigured ADCS PKI templates permit instant domain compromise, while classical-only asymmetric key exchange exposes long-shelf-life intellectual property and regulated records to Harvest-Now-Decrypt-Later decryption.
remediation:     Audit ADCS templates with Certipy/PKIAudit and disable ENROLLEE_SUPPLIES_SUBJECT on client-authentication templates unless Manager Approval is required; disable HTTP /certsrv/ (ESC8) and enforce EPA; enable SMBv3 encryption; publish a Cryptographic Bill of Materials (CBOM) and enable hybrid PQC key exchange (X25519MLKEM768) on external TLS 1.3 gateways per NIST FIPS 203/204.
detection_engineering: Monitor Windows Event IDs 4886 and 4887 (Certificate Services issued certificate) for SubjectAltName mismatches; alert on legacy TLS 1.0/1.1 handshakes in NDR telemetry.
verification_steps: Verify ADCS templates report zero ESC1-ESC8 vulnerabilities and confirm TLS 1.3 with hybrid PQC key groups is active on edge gateways.
owner:           Security Architecture & PKI Team
effort:          Medium
framework_refs:  NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA); CNSA 2.0; NZISM Chapter 17; CIS Controls v8 3.10; ISO 27001 A.8.24


id:              F-0021
title:           [Tier-2 11. Cryptography, PKI (ADCS) & PQC] TLS cipher suite, ADCS ESC1-ESC8 & NIST FIPS 203 Post-Quantum readiness validation
severity:        Medium
cvss:            5.5
workstream:      validation
assets:          10.50.30.15
status:          confirmed
description:     Evaluated Schannel TLS protocol enforcement, ADCS template hygiene, and NIST FIPS 203 (X25519MLKEM768) hybrid PQC readiness (False).
evidence:        engagement/assets/tier23-validation-results.json (T2-CRYPTO-CIPHERS-01)
attack_path:     Controlled Tier-2 validation / canary check (T2-CRYPTO-CIPHERS-01) confirmed a hardening or detection telemetry gap in 11. Cryptography, PKI (ADCS) & PQC.
mitre_attack:    T1649 (Steal or Forge Authentication Certificates), T1557 (Adversary-in-the-Middle)
business_impact: Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.
remediation:     Disable TLS 1.0/1.1, harden ADCS templates against ESC1/ESC8, and enable hybrid Post-Quantum key exchange (X25519MLKEM768) on edge TLS 1.3 gateways.
detection_engineering: Monitor Windows Event IDs 4886/4887 for anomalous certificate SAN requests and NDR for legacy TLS handshakes.
verification_steps: Re-runInvoke-Tier2And3Validation.ps1 -DomainTask T2-CRYPTO-CIPHERS-01 -Tier 2 and verify outcome reports CONTROL_VERIFIED or TELEMETRY_VERIFIED.
owner:           Purple Team & Security Engineering
effort:          Medium
framework_refs:  NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA); CNSA 2.0; NZISM Chapter 17


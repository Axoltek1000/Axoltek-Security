# Engagement State

**Engagement:** SAMPLE - internal posture assessment (example only)  |  **Phase:** Completed  |  **Last updated:** 2026-10-30T17:51:23+00:00

## Durable Task Queue
| Task ID | Phase | Tool | Target | Status | Updated |
|---|---|---|---|---|---|
| `T1-DISC-CIDR-01` | Phase 1: Discovery | `nmap` | `10.50.10.0/24` | **FALLBACK_USED** | 2026-10-30T17:50:46+00:00 |
| `T1-DISC-CIDR-02` | Phase 1: Discovery | `nmap` | `10.50.20.0/24` | **FALLBACK_USED** | 2026-10-30T17:50:46+00:00 |
| `T1-SVC-HOST-001` | Phase 2: Service Scan | `nmap` | `10.50.30.15` | **FALLBACK_USED** | 2026-10-30T17:50:46+00:00 |
| `T1-HOST-POSTURE-01` | Phase 3: Host & Wi-Fi Audit | `native-posture-collector` | `EXAMPLE-PC` | **COMPLETED** | 2026-10-30T17:50:49+00:00 |
| `T1-EXPANDED-DISCOVERY-01` | Phase 3b: Expanded Discovery | `Invoke-ExpandedDiscovery.ps1` | `enterprise-scope` | **COMPLETED** | 2026-10-30T17:50:58+00:00 |
| `T2-VLAN-ISOLATION-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:08+00:00 |
| `T2-CRED-AUDIT-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:08+00:00 |
| `T2-NHI-OAUTH-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:08+00:00 |
| `T2-DB-HANDSHAKE-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:09+00:00 |
| `T2-CLOUD-CSPM-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:10+00:00 |
| `T2-EMAIL-SPOOFCHECK-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:10+00:00 |
| `T2-APPSEC-SCAN-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:10+00:00 |
| `T2-K8S-BENCH-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:10+00:00 |
| `T2-HOST-PRIVESC-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:11+00:00 |
| `T2-OT-BOUNDARY-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:12+00:00 |
| `T2-CRYPTO-CIPHERS-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:12+00:00 |
| `T2-AI-REDTEAM-01` | Phase 4: Tier-2 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:14+00:00 |
| `T3-HARDENING-FINAL-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:17+00:00 |
| `T3-PURPLE-TELEMETRY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **DENIED_OR_FAILED** | 2026-10-30T17:51:17+00:00 |
| `T3-IAM-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **DENIED_OR_FAILED** | 2026-10-30T17:51:17+00:00 |
| `T3-NHI-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **DENIED_OR_FAILED** | 2026-10-30T17:51:17+00:00 |
| `T3-DB-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **DENIED_OR_FAILED** | 2026-10-30T17:51:18+00:00 |
| `T3-CLOUD-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:19+00:00 |
| `T3-EMAIL-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:19+00:00 |
| `T3-APPSEC-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:19+00:00 |
| `T3-K8S-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:19+00:00 |
| `T3-OT-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:19+00:00 |
| `T3-CRYPTO-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:20+00:00 |
| `T3-AI-CANARY-01` | Phase 5: Tier-3 Execution | `Invoke-Tier2And3Validation.ps1` | `10.50.30.15` | **COMPLETED** | 2026-10-30T17:51:22+00:00 |


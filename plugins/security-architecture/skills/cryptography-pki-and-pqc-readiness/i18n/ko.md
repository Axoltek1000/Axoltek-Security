<!-- translation: lang=ko source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 암호 민첩성, 내부 PKI 및 양자 내성 암호(PQC) 대비 (`cryptography-pki-and-pqc-readiness`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

공격자는 오래 보관되는 지식 재산, 국가 기밀, 금융 기록, 의료 데이터를 대상으로 **지금 수집하고 나중에 해독하는(Harvest-Now, Decrypt-Later, HNDL)** 수집 활동을 적극적으로 벌이고 있습니다. 한편 내부 공격자는 잘못 구성된 Active Directory Certificate Services(ADCS) 템플릿을 악용하여 일반 도메인 사용자에서 몇 초 만에 Domain Admin으로 권한을 상승시키는 일이 흔합니다.

**사전 조건:** `scope-and-authorization`을 통과했고 `safety-ruleset` 아래에서 작업해야 합니다.

## Tier 1 — 자율 읽기 전용 암호 및 PKI 감사
1. **전송 계층과 암호 위생 (TLS / SSH / SMB):**
   - 외부 및 내부 엔드포인트에서 사용 중단된 프로토콜을 감사합니다: SSLv2/v3, TLS 1.0, TLS 1.1, SSHv1, 그리고 암호화되지 않은 SMB/HTTP/Telnet/FTP.
   - 약한 암호 스위트(RC4, 3DES, NULL, EXPORT, EtM 없는 CBC 모드 암호, 전방 비밀성이 없는 RSA 키 교환)와 약한 DH 그룹(2048비트 미만)을 표시합니다.
   - 인증서 유효성, 키 길이(RSA 2048비트 미만 또는 ECC P-256 미만 표시), 약한 서명 해시(MD5, SHA-1), 운영 서비스의 와일드카드/자체 서명 인증서를 확인합니다.
2. **Active Directory Certificate Services(ADCS)와 내부 PKI 위생:**
   - `CN=Configuration,DC=...` 인증서 템플릿(`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`)을 읽기 전용 LDAP로 점검하여 대표적인 **ESC1–ESC8** 노출을 찾습니다:
     - **ESC1:** 권한이 낮은 사용자가 임의의 `SubjectAltName`(`ENROLLEE_SUPPLIES_SUBJECT`)을 지정할 수 있는 클라이언트 인증 템플릿으로, 즉시 Domain Admin을 가장할 수 있게 됩니다.
     - **ESC2 / ESC3:** 일반 사용자에게 열려 있는 Any Purpose EKU 또는 Certificate Request Agent 템플릿.
     - **ESC4:** 인증서 템플릿 객체에 대한 과도한 ACL(`WriteOwner`, `WriteDacl`, `WriteProperty`).
     - **ESC8:** NTLM 릴레이(`MITRE T1557.001`)에 취약한 평문 HTTP 웹 등록(`/certsrv/`).
3. **양자 내성 암호(PQC) 목록 작성과 대비 (CBOM):**
   - 기밀 유지 기간이 5년을 넘는 데이터를 보호하는 데 양자 컴퓨터에 취약한 비대칭 알고리즘(RSA, ECDH, ECDSA, Ed25519)에 의존하는 시스템을 찾아 암호 자재 명세서(Cryptographic Bill of Materials, CBOM)를 만듭니다.
   - 외부 웹 게이트웨이, CDN, VPN, 최신 TLS 스택이 하이브리드 양자 내성 키 교환(예: NIST FIPS 203에 따른 `X25519MLKEM768` / `X25519Kyber768`)을 지원하는지 확인합니다.

## Tier 2 — 운영자 승인 심층 암호 및 템플릿 검증
`approvals.json`에 운영자의 명시적 승인이 필요합니다:
1. **전체 TLS/SSH 핸드셰이크 열거 (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - 범위 내 게이트웨이와 애플리케이션 로드 밸런서에 대해 통제된 암호 열거를 실행하여 엄격한 TLS 1.2/1.3 암호 순서와 HSTS 적용을 검증합니다.

## Tier 3 — 엄격히 제한된 최종 강화 및 PKI 텔레메트리 검증
관리자와 CISO의 이중 승인, SOC 통보, 변경 작업 시간대가 필요합니다:
1. **ADCS 등록 및 인증서 이상 탐지 검증:**
   - 특권 SAN이 없는 무해한 테스트 인증서를 요청하고, 비정상적인 SAN이나 EKU가 있을 때 Windows 이벤트 ID `4886` / `4887`(인증서 서비스가 요청을 받음/승인하고 인증서를 발급함)에 대해 SIEM 알림이 발생하는지 검증합니다.

## 프레임워크 참조
- **NIST 양자 내성 암호 표준:** FIPS 203(`ML-KEM`), FIPS 204(`ML-DSA`), FIPS 205(`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** 17장(암호 — 승인된 알고리즘, TLS, 인증서 관리)
- **CIS Controls v8 및 ISO 27001:** CIS 3.10(민감한 데이터는 암호화된 상태로만 전송), ISO/IEC 27001:2022 A.8.24(문서화된 규칙에 따른 암호 기술 운용)
- **MITRE ATT&CK:** `T1649`(인증 인증서 탈취 또는 위조), `T1557`(중간자 공격, Adversary-in-the-Middle)

## Axoltek으로 실행하기

이 영역의 자동화는 부분적입니다. 실제로 무엇이 측정되었는지 사용자에게 분명히 알리십시오.

| 점검 | 현재 Axoltek이 하는 일 |
|---|---|
| 구형 TLS 1.0/1.1과 SMB 암호화 | **평가에 사용하는 컴퓨터 자체의** Windows 설정에서 읽습니다(Tier 1). 범위 밖의 호스트는 고객 발견 사항이 아니라 커버리지 공백으로 보고됩니다. |
| 범위 내 엔드포인트의 TLS/암호 스캔 | 자동으로 실행되지 않습니다. 팀이 보호 래퍼 `tools/runner/Invoke-SafeScan.ps1`을 통해 testssl.sh를 실행하고 그 JSON을 `<eng>/evidence/*testssl*.json`으로 저장하면, 발견 사항 단계에서 가져옵니다(Low 심각도 이상, 파일당 최대 40개). |
| 원격 호스트 설정 (SMBv1, SMB 서명, NTLMv1/LM, WDigest, SSH 비밀번호 및 root 로그인, 평문 원격 접속 서비스) | 자격 증명 기반 강화 규칙에서 다룹니다. `host-hardening-benchmark`와 `credentialed-host-collection`을 참고하십시오. |
| ADCS ESC1-ESC8 템플릿 검토 | 측정하지 않습니다. 보고서에는 "Not assessed"(평가되지 않음)로 표시됩니다. 위에서 설명한 대로 읽기 전용 LDAP로 직접 수행하십시오. |
| 양자 내성 하이브리드 키 교환 (ML-KEM) | 측정하지 않습니다. 보고서에는 "Not assessed"(평가되지 않음)로 표시됩니다. |
| Tier 2 작업 `T2-CRYPTO-CIPHERS-01` | 수집된 암호 상태 파일을 다시 읽고 판정을 기록합니다. 제목과 달리 암호를 직접 열거하지는 **않습니다**. |
| Tier 3 작업 `T3-CRYPTO-CANARY-01` | "Not executed"(실행되지 않음)로 기록됩니다. 자동 카나리아는 없습니다. 운영자가 승인된 등록을 수행하고 SIEM 결과를 기록합니다. |

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. 일반 Tier 1 실행으로 로컬 암호 상태를 수집합니다. **보안 평가 실행**(`gui.btn_run`, 도움말 ID `run.controls`)을 누릅니다.
2. Tier 2 작업의 경우: **02 · 실행 Tier & 거버넌스**(`gui.card_tier`, 도움말 ID `tier`)에서 Tier 2를 선택하고 **승인하는 Tier-2 작업**(`gui.legend_t2`, 도움말 ID `tier.tasks`) 아래의 `T2-CRYPTO-CIPHERS-01`을 체크합니다.
3. **04 · 산출물 & 경영진 허브**(`gui.card_deliverables`, 도움말 ID `deliverables`)에서 발견 사항을 엽니다. 암호 관련 발견 사항은 `crypto` 작업 흐름(workstream)을 사용하며, "Not assessed" 항목은 커버리지 공백 목록에 나타납니다.

**CLI.** 저장소 루트에서 실행합니다. `python -m axoltek...` 명령 전에 PowerShell에서는 `$env:PYTHONPATH='tools'`, bash에서는 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| Tier 1 실행 (암호 상태 모듈 포함) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| 암호 작업을 승인한 Tier 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| 보고서 다시 만들기 | `python -m axoltek.report.cli render <eng>` |

**결과 위치.** `<eng>/assets/crypto-pqc-posture.json`(측정값. `null`은 평가되지 않았다는 뜻). Tier 2와 Tier 3 작업 기록: `<eng>/assets/tier23-validation-results.json`. 발견 사항: `<eng>/findings/`. 보고서: `<eng>/report/`.

**Tier.** 로컬 상태 읽기는 Tier 1입니다. 다른 시스템에 대한 능동적 암호 스캔과 암호 작업은 Tier 2입니다. ADCS 등록 카나리아는 Tier 3이며 수동입니다.

**확인 방법.** `crypto-pqc-posture.json`을 열어 각 값을 확인하십시오. `true`/`false`는 측정된 값이고, `null`은 측정되지 않은 값입니다. 모든 `null`이 보고서에 통과가 아니라 "Not assessed"로 표시되는지 확인하십시오. 팀이 직접 수행하고 증거를 기록하지 않은 한, PQC 대비나 ADCS 위생을 점검했다고 절대 설명하지 마십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
<!-- labels:end -->
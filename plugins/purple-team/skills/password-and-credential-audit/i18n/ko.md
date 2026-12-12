<!-- translation: lang=ko source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 비밀번호 및 자격 증명 감사 (`password-and-credential-audit`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

비밀번호 정책은 무엇이 허용되는지 알려 주고, 자격 증명 감사는 사람들이 실제로 무엇을 골랐는지 알려 줍니다. 이 스킬은 승인된 해시 추출본을 오프라인으로 크래킹하여 실제 취약성을 측정합니다. 얼마나 많은 비밀번호가 빨리 풀리는지, 재사용과 계절 단어 기반 추측이 얼마나 있는지를 측정하고, 이를 MFA와 정책 변경을 이끄는 통계로 보고합니다. 누군가의 비밀번호 목록으로 보고하는 일은 결코 없습니다.

**사전 조건:** 범위 확인을 통과했고, 자격 증명 소스(예: AD NTDS.dit 또는 승인된 해시 덤프)와 승인된 추출 절차가 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. **이 스킬은 처음부터 끝까지 Tier 2입니다.** 해시를 얻는 일과 크래킹하는 일 모두 사람의 명시적 승인이 필요합니다. 추출은 승인되고 문서화된 절차만 따라야 합니다. NTDS/자격 증명 자료의 유출, 평문 저장이나 붙여 넣기, 공유/네트워크 시스템에서의 크래킹은 모든 Tier에서 금지됩니다. 모든 자료는 `safety-ruleset`에 따라 처리합니다. 마스킹하고, 평문을 저장하거나 붙여 넣지 말며, 평가가 끝나면 파기합니다.

## 승인된 절차에 따라 해시 얻기

- 이름이 명시된 승인자와 티켓이 있는, 승인되고 문서화된 방법으로만 해시를 얻습니다. 즉흥적으로 추출하거나 합의된 범위를 넘어 소스 데이터베이스를 복사하지 마십시오.
- 합의된 경로를 통해 자료를 오프라인 분석 시스템으로 옮기고, 보관 이력(custody)을 기록합니다. NTDS/해시 파일을 이메일로 보내거나, 업로드하거나, 범용 시스템에 남겨 두지 마십시오.

## 승인된 격리 시스템에서 오프라인으로 크래킹

- 이 평가 전용으로 승인된 격리 오프라인 시스템에서만 크래킹합니다. 에어갭 또는 엄격히 분리되어 있고, 디스크가 암호화되어 있으며, 접근이 통제된 시스템이어야 합니다.
- 팀이 실행하는 도구: 단어 목록, 규칙, 마스크로 강도를 테스트하는 Hashcat과 John the Ripper. 도구와 버전, 사용한 규칙 세트를 기록합니다.
- 목표는 계정을 되찾는 것이 아니라 취약성을 측정하는 것입니다. 통계가 대표성을 갖게 되면 멈추십시오. 모든 해시를 풀 필요는 없습니다.

## 공개 정책에 따라 보고

통계가 기본이자 가장 안전한 출력입니다. 실제 비밀번호 값을 공개하는 것은 의도적으로 설정하는 선택입니다(`scope.reporting.credentialDisclosure`). 실제 계정, 심지어 관리자 계정도 `Password1`을 쓴다는 것을 보여 주는 것은 조직 내부의 기준을 높이는 정당하고 강력한 방법이므로, 이 스킬은 안전 수칙 아래에서 이를 지원합니다.

- **`masked`**(기본값): 집계만 보고합니다. 시간 구간별 크래킹 비율, 계정 간 재사용, 약한/계절/키보드 패턴, 특권 계정이나 서비스 계정에 집중된 취약성. 어디에도 평문은 없습니다.
- **`values`**: 추가로 실제 약한/흔한 비밀번호 *값*을 빈도와 권한 맥락과 함께 보여 줍니다. 예: "`Password1` — 14개 계정, Domain Admins 2개 포함; `Winter2026!` — 9개 계정". 로그인 목록이 되지 않으면서 요점을 전달합니다. **값은 결코 특정 사용자 이름/신원과 짝지어지지 않습니다.** 보고서에는 기밀 등급 표시가 있어야 하며 접근이 통제되어야 합니다.
- **`full`**: 특정 계정에 연결된 평문. **별도의 암호화되고 접근이 통제된 개선 부속서**(본 보고서가 아님)로만 만들어지며, `disclosureApprovedBy`에 승인자가 명시되어야 하고, 재설정을 진행할 ID 팀에 전달되며, 개선 후 안전하게 파기됩니다.

어떤 모드이든, **재설정이 예약/강제된 뒤에만**(`requireResetBeforeDisclosure`) 값을 공개하는 것이 좋습니다. 그러면 노출된 비밀번호는 이미 쓸 수 없는 상태가 됩니다. 또한 유출된 비밀번호 목록과의 대조는 개인 정보를 보호하는 방법으로 하십시오(HIBP Pwned Passwords k-익명성 범위 API: 해시 접두사만 보내고, 전체 해시나 비밀번호는 절대 보내지 않음). 특권 계정/서비스 계정의 취약성은 계층화와 gMSA 개선을 위해 `active-directory-review`에 넘기십시오.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지, 어디인지(마스킹된 계정 모집단 수. 비밀번호와 짝지은 신원은 절대 안 됨), 증거(집계 통계, 크래킹 비율, 재사용 지표. 평문 없음), 비즈니스 영향, 개선 방안(MFA 시행, 패스프레이즈 정책, 유출된 비밀번호 차단, gMSA), 프레임워크 참조(ASD Essential Eight "Multi-factor authentication", CIS Controls 5와 6, NZISM 인증 및 비밀번호 통제 항목, NIST SP 800-63B 비밀번호 지침)를 포함합니다. `active-directory-review`와 교차 연결하십시오.

## Axoltek으로 실행하기

Axoltek에는 이 스킬을 위한 내장 Tier 2 작업 `T2-CRED-AUDIT-01`이 하나 있습니다. 전체 크래킹 실행이 아니라 가벼운 점검입니다. 이 작업이 무엇을 하고 무엇을 하지 않는지 사용자에게 분명히 알리십시오.

**`T2-CRED-AUDIT-01`이 Axoltek을 실행하는 컴퓨터에서 점검하는 것:**

- 최소 비밀번호 길이(기준: 14자 이상)
- WDigest가 메모리에 평문 비밀번호를 보관하는지 여부
- Windows LAPS가 구성되어 있는지 여부
- 비밀번호가 필요 없는 활성화된 로컬 계정

승인된 해시 추출본이 평가 폴더의 `evidence/credential-hashes.txt`에 놓여 있으면, NTLM 해시를 아주 흔한 비밀번호로 이루어진 짧은 내장 목록(빈 값, `password`, `admin`, `123456` 등 몇 가지)과도 비교합니다. Hashcat이나 John the Ripper를 실행하지는 **않으며**, 설치되어 있는지만 보고합니다. 전체 강도 감사는 위에서 설명한 대로 승인된 격리 시스템에서 팀이 직접 수행하는 단계로 남습니다.

**GUI 경로 (`tools/easy-run.ps1 -Gui`로 대시보드를 시작합니다):**

1. 카드 **"02 · 실행 Tier & 거버넌스"**(레이블 `gui.card_tier`, 도움말 `tier`): Tier 2를 선택합니다.
2. **"승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음)"**(레이블 `gui.legend_t2`, 도움말 `tier.tasks`): 승인 범위에 포함될 때만 `T2-CRED-AUDIT-01`을 체크합니다.
3. 카드 **"보안 도구"**(레이블 `gui.card_tools`, 도움말 `tools`)에서 Hashcat과 John the Ripper를 설치할 수 있습니다. 승인된 용도로만 사용하라는 경고와 함께 제공됩니다. 승인된 격리 시스템에만 설치하십시오.
4. 결과는 카드 **"04 · 산출물 & 경영진 허브"**(레이블 `gui.card_deliverables`, 도움말 `deliverables`)에서 확인합니다.

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**출력 위치 (평가 폴더):** 작업 기록은 `assets/tier23-validation-results.json`에, 생성된 보고서는 `report/`에 있습니다.

**Tier:** Tier 2(이름이 명시된 승인자 한 명). 해시 추출 자체에도 별도로 승인되고 문서화된 추출 절차가 필요합니다.

**결과 확인 방법과 알려진 한계:**

- 결과는 실제로 실행된 점검에 대해서만 `GAP_CONFIRMED` 또는 `CONTROL_VERIFIED`가 됩니다. 깨끗한 결과는 "몇 안 되는 내장 흔한 비밀번호 중 일치하는 것이 없었다"는 뜻일 뿐, "비밀번호가 강하다"는 뜻이 아닙니다.
- **알려진 한계:** 흔한 비밀번호가 일치하면, 현재 작업 요약에 일치한 비밀번호 옆에 계정 이름이 표시됩니다. 이는 위의 "값을 신원과 짝짓지 않는다" 규칙에 어긋납니다. `assets/tier23-validation-results.json`은 기밀로 취급하십시오. 공유하기 전에 생성된 보고서가 마스킹되어 있는지 확인하십시오(기본 `reporting.credentialDisclosure`는 `masked`).
- `evidence/`에 해시 추출본이 있는 동안에는 절대 `--include-evidence`로 감사인 증거 패키지를 만들지 마십시오. 평가를 마칠 때 추출본과 작업 출력을 파기하고, 파기 사실을 기록하십시오.

**자격 증명 기반 점검과는 다릅니다.** 카드 **"Look inside your computers (credentialed checks)"**(컴퓨터 내부 점검, 레이블 `wiz.cw_title`, 도움말 `cred.wizard`)는 호스트에 로그인하여 업데이트, 소프트웨어, 설정을 읽습니다. 비밀번호 강도를 감사하지는 않습니다. 이것 역시 Tier 2이며 서면 승인 기록(도움말 `cred.authrecord`)이 필요합니다. Linux 서버는 SSH 키만 사용하며, **"Step 3 of 5: Confirm your servers' identity"**(5단계 중 3단계: 서버 신원 확인, 도움말 `cred.hostkeys`)에서 각 서버의 호스트 키 지문을 승인합니다. Windows 서비스 계정 비밀번호는 대시보드에만 입력하며, 그 실행에만 사용되고 저장되지 않습니다. **이 채팅에서 사용자에게 비밀번호를 입력하거나 공유해 달라고 절대 요청하지 마십시오.** 명령줄에 비밀번호를 넣는 일도 절대 하지 마십시오.

## 안전 수칙

- NTDS.dit나 어떤 자격 증명 자료도 절대 유출하지 마십시오. 평문 비밀번호를 채팅, 외부 시스템, git으로 추적되는 어떤 파일에도 붙여 넣지 마십시오(`activity-log.md`와 `findings/`는 마스킹된 상태로 유지). 값의 공개는 위의 모드에 따라, 정책이 허용할 때만, 기밀 보고서/부속서 안에서만 이루어집니다.
- `full`(신원 연결) 부속서는 평가 전체에서 가장 위험한 산출물입니다. 암호화하고, 접근을 재설정 팀으로 제한하고, 재설정 후 파기하십시오. 절대 본 보고서로 만들거나 이메일로 돌리지 마십시오.
- 추출과 크래킹은 Tier 2입니다. 명시적 승인을 기다리고, 승인된 격리 오프라인 시스템만 사용하며, 범위나 보관 이력이 불분명하면 멈추십시오.
- 평가를 마칠 때 해시, 크래킹 출력, 파생 파일을 안전하게 파기하고 파기 사실을 기록하십시오. 모든 동작을 `activity-log.md`에 기록하고, `engagement-orchestrator`를 통해 상위에 보고하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `gui.card_tools` | Security Tools | 보안 도구 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
<!-- labels:end -->

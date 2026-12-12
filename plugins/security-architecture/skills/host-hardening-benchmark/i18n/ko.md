<!-- translation: lang=ko source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# 호스트 강화 벤치마크 (`host-hardening-benchmark`)
> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.
패치되어 지원을 받는 상태가 곧 강화된 상태는 아닙니다. 패치가 모두 적용된 호스트도 불필요한 서비스, 약한 프로토콜, 광범위한 로컬 관리자 권한, 빈약한 로깅 같은 안전하지 않은 기본값을 그대로 가지고 있을 수 있습니다. 이 스킬은 공인된 벤치마크를 기준으로 설정을 측정하고 그 차이를 점수가 매겨진 발견 사항으로 바꿉니다. 이는 설정이 아니라 버전 최신성을 다루는 `patch-and-eol-review`를 보완합니다.

**사전 조건:** 범위 확인을 통과했고, 대상 호스트와 기준선이 `engagement/scope.md`에 있으며, 자격 증명 기반 접근이나 내보낸 설정을 사용할 수 있고, `safety-ruleset` 아래에서 작업해야 합니다. 기관이 이미 내보낸 설정에 점수를 매기거나 이미 수집한 증거를 다시 평가하는 일은 Tier 1입니다. 설정을 읽기 위해 호스트에 로그인하는 일(Axoltek의 WinRM/SSH 자격 증명 기반 수집)은 **Tier 2**입니다. 서면 승인 기록과 승인된 Tier 2 실행이 필요합니다(`credentialed-host-collection` 참고). 설정을 바꾸는 일은 무엇이든 이 스킬의 범위 밖입니다.

## 벤치마크 기준으로 점수 매기기

1. **플랫폼별로 권위 있는 기준선을 고릅니다.** OS/역할에는 CIS Benchmarks 또는 DISA STIGs를, 기관 자체의 골드 이미지가 있으면 그것을 사용합니다. 어떤 벤치마크, 버전, 프로필(예: CIS Level 1과 Level 2)로 점수를 매겼는지 기록합니다.
2. **읽기 전용으로 평가를 실행합니다.** 도구(팀이 실행, 예시): CIS-CAT(Lite 무료 / 회원용 Pro), Unix/Linux용 Lynis, SCAP 콘텐츠를 사용하는 OpenSCAP, 그리고 Windows GPO를 Microsoft 기준선과 비교하는 Microsoft Security Compliance Toolkit + Policy Analyzer.
3. **통과/실패 목록만이 아니라 벤치마크 점수를 보고합니다.** 호스트 등급별 준수율(%)과 근본 원인별로 묶은 실패한 통제 항목을 제시합니다.

## 흔한 약한 설정 찾기

- 불필요한 서비스와 구형 프로토콜이 켜져 있음(SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- 과도하거나 관리되지 않는 로컬 관리자 권한. LAPS 방식의 로컬 관리자 비밀번호 관리가 없음.
- 로깅/감사 정책이 빈약하거나 없음. 명령줄/PowerShell 로깅 없음.
- 화면 잠금과 유휴 시간 제한이 적용되지 않음. Secure Boot / 측정 부팅이 꺼져 있음.
- 애플리케이션과 OS 강화의 공백: 제한 없는 스크립트 호스트, Office 매크로가 차단되지 않았거나 신뢰할 수 있는/서명된 출처로 제한되지 않음.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지, 어디인지(마스킹된 호스트 등급별 수), 증거(벤치마크 통제 항목 ID + 측정값), 비즈니스 영향, 개선 방안(적용할 구체적인 설정 변경이나 기준선), 프레임워크 참조(CIS Benchmarks와 CIS Control 4 "Secure Configuration", DISA STIGs, ASD Essential Eight "User Application Hardening" / "Configure Microsoft Office Macro Settings" / OS 강화, NZISM 시스템 강화, NIST CSF Protect에 매핑)를 포함합니다. 준수 점수는 `maturity-benchmark`에 넘기고, 점수는 `risk-scoring`으로 매깁니다.

## 안전 수칙

- 이 스킬은 설정만 평가합니다. 어떤 설정도 적용하거나, 되돌리거나, 효과를 테스트하지 않습니다. 수집된 증거를 평가하는 것은 Tier 1이고, 호스트에 로그인하여 수집하는 것은 Tier 2입니다. 개선은 기관 자체 기준선에 대해 기관의 변경 절차를 거쳐 진행됩니다.
- 원격 추론보다 자격 증명 기반의 로컬 읽기를 우선하십시오. 확인할 수 없었던 설정은 추측하지 말고 그렇다고 기록하십시오.
- 벤치마크 출력에는 약한 호스트의 구체적인 이름이 나옵니다. `safety-ruleset`에 따라 처리하고 모든 스캔 실행을 `activity-log.md`에 기록하십시오.

## Axoltek으로 실행하기

Axoltek은 자체 읽기 전용 강화 규칙(Windows 21개, Linux 16개, Axoltek 고유 문구)을 `data/hardening/windows.json`과 `data/hardening/linux.json`에 담아 제공합니다. 이 규칙은 자격 증명 기반 수집기가 읽은 설정에 대해 평가됩니다. 규칙 안의 벤치마크 참조(`refs`)는 식별자일 뿐이며 검증되지 않은 상태로 제공됩니다. 누군가 라이선스가 있는 벤치마크 사본과 대조하기 전까지 발견 사항에는 "(unverified cross-reference)"(검증되지 않은 상호 참조)로 표시됩니다. 결과를 CIS-CAT 점수나 인증된 벤치마크 결과로 제시하지 마십시오.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **02 · 실행 Tier & 거버넌스**(`gui.card_tier`, 도움말 ID `tier`): Tier 2를 선택합니다. 호스트에 로그인하는 것은 Tier 2 동작입니다.
2. **컴퓨터 내부 살펴보기(자격 증명 기반 점검)**(`wiz.cw_title`, 도움말 ID `cred.wizard`): 다섯 단계를 따릅니다. 1단계는 서면 허가를 기록합니다(`cred.permission`, `cred.authrecord`). 2단계는 Windows 점검 깊이(`cred.windows_depth`)와 Linux 로그인(`cred.linux`)을 설정합니다. 3단계에서는 사용자에게 각 Linux 서버의 신원 지문을 확인하도록 요청합니다(`cred.hostkeys`). 4단계는 선택 사항이며 기본적으로 꺼져 있는 sudo 허용 목록입니다(`cred.sudo`). 5단계에서 실행 내용을 검토합니다(`cred.review`).
3. **보안 평가 실행**(`gui.btn_run`, 도움말 ID `run.controls`)을 누릅니다.
4. 컴퓨터별 결과는 **자격 증명 기반 점검 결과**(`wiz.cw_res_title`, 도움말 ID `cred.results`)에서 확인합니다. **최신 취약점 데이터로 다시 확인**(`wiz.cw_rematch_btn`)는 새로 로그인하지 않고 오프라인으로 강화 규칙을 다시 실행합니다.

로그인 정보는 GUI 입력란에만 입력합니다. 사용자에게 비밀번호, 키, 패스프레이즈를 채팅에 입력하거나 붙여 넣으라고 절대 요청하지 마십시오. Linux는 키 기반 로그인을 권장하며, 비밀번호 방식은 아예 없습니다.

**CLI.** 저장소 루트에서 실행합니다. `python -m axoltek...` 명령 전에 PowerShell에서는 `$env:PYTHONPATH='tools'`, bash에서는 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| Tier 2 실행 중 설정 수집 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (Tier 2 실행이 자격 증명 기반 수집기를 켭니다. 로그인 정보는 운영자가 자기 셸에서 설정한 환경 변수에서 가져오며, 채팅이나 명령줄에서 가져오는 일은 절대 없습니다) |
| 오프라인으로 규칙 다시 평가 (대상에 접속하지 않음) | `python -m axoltek.patch.hardening_rules <eng>` |
| 다른 규칙 폴더 사용 | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| 규칙 파일만 점검 | `python -m axoltek.patch.hardening_rules --validate-only` |
| 전체(취약점, 지원 종료, 강화)를 오프라인으로 다시 대조. 러너 방식은 보고서도 다시 만듭니다 | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` 또는 `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| 보고서 생성 | `python -m axoltek.report.cli render <eng>` |

**결과 위치.** 수집된 설정: `<eng>/assets/host-config.json`. 수집기가 실행한 모든 원격 명령: `<eng>/evidence/credentialed/<run_id>/commands.jsonl`. 실패한 규칙마다 하나로 묶은 발견 사항: `<eng>/findings/f-harden-NN-*.md`(`F-HARDEN-NN`, `confidence: confirmed (credentialed)`). 통과를 포함한 규칙별 결과: `<eng>/evidence/check-results.jsonl`. 보고서에서는 `<eng>/report/`의 엔드포인트 작업 흐름 아래에 표시됩니다.

**Tier.** 수집은 Tier 2입니다(서면 승인, 승인된 실행, Linux의 호스트 키 승인, sudo는 이중 동의가 있을 때만). 규칙 평가는 Tier 1이며 오프라인입니다.

**확인 방법.** 명령은 `hardening: N finding(s)`를 출력합니다. `evidence/check-results.jsonl`을 열어 모든 규칙에 결과가 있는지 확인하십시오. 설정을 읽을 수 없었던 규칙은 `not_evaluated`로 표시됩니다. 이것은 통과가 아니라 "점검하지 않음"으로 보고하십시오. 어떤 호스트가 `host-config.json`에 없다면 로그인에 실패한 것이며, 그 이유는 **자격 증명 기반 점검 결과**에 있습니다.
---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.cw_res_title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `help.cred.results.title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 최신 취약점 데이터로 다시 확인 |
<!-- labels:end -->

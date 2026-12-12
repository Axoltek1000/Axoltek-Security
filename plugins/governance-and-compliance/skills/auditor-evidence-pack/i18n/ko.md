<!-- translation: lang=ko source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 감사인 증거 패키지 (`auditor-evidence-pack`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

이 패키지는 감사인이 보통 요청하는 모든 것을 하나의 zip 파일에 담고, 모든 파일의 지문(SHA-256)을 함께 넣어 나중에 바뀐 것이 있으면 탐지할 수 있게 합니다. 이는 **변조 탐지 가능(tamper-evident)**할 뿐이며, "변조 불가", "포렌식적으로 건전함", "법정 증거 능력 있음"이 아닙니다. 그런 표현은 절대 쓰지 마십시오.

이 패키지는 감사인이 자신의 작업을 계획하도록 돕습니다. 감사 의견, 인증, 증명(attestation), SOC 2 보고서, ASV 스캔, QSA 평가, 적용성 보고서(Statement of Applicability)가 **아닙니다**. 사용자가 패키지를 보내기 전에 이 점을 분명하게 말하십시오.

## 만들기 전에

1. **보고서가 먼저입니다.** 패키지는 `report/report-model.json`을 사용합니다. 이 파일이 없으면 패키지가 모델을 직접 만들지만, 먼저 보고서를 생성하면(`compliance-framework-mapping` 스킬 참고) 무엇이든 컴퓨터 밖으로 나가기 전에 사용자가 발견 사항을 검토할 수 있습니다.
2. **프레임워크.** 매트릭스와 준비 상태 시트는 보고서용으로 고른 프레임워크를 다룹니다. 고른 것이 없으면 조직 프로필을 따르고, 그것도 없으면 ISO 27001 + SOC 2 + PCI DSS + NIST CSF를 사용합니다.
3. **개인 정보.** 감사인에게 증거 파일이 정말 필요한지 물어보십시오. 증거에는 이름, 주소, 계정 이름이 들어 있을 수 있습니다. 기본적으로 증거 파일은 제외되며, 패키지에는 지문만 나열됩니다. 감사인이 필요로 하고 사용자가 공유할 수 있는 경우에만 포함하십시오.
4. **서명 (선택 사항).** 서명은 어떤 운영자 키가 패키지를 만들었는지 증명합니다. 운영자의 Ed25519 키가 필요합니다. 암호 문구(passphrase)는 사용자가 GUI에 직접 입력하거나, 명령줄에서는 `AXOLTEK_KEY_PASSPHRASE` 환경 변수나 `--passphrase-stdin`으로 넘깁니다. 사용자에게 암호 문구나 비밀번호를 채팅에 입력하라고 요청하지 말고, 명령줄에 넣지 마십시오.

## 들어 있는 내용

| 항목 | 내용 |
|---|---|
| `README.html` / `README.md` | 패키지가 무엇이고 무엇이 아닌지, 언어 안내("영어판이 기준입니다") |
| `00-pack-manifest.json` | 모든 파일의 SHA-256과 크기, 카탈로그 및 매핑 버전, 피드 날짜, 언어, 마스킹 방식, `pack_sha256` |
| `00-pack-manifest.json.sig` | 서명한 경우에만: 목록에 대한 Ed25519 서명 |
| `01-scope-and-authorization/` | 허가 기록 요약, 범위 요약, 테스트 기간과 Tier |
| `02-methodology.html` / `.md` | 점검 수행 방법, 피드와 그 날짜, AI 사용 설명 |
| `03-limitations.md` | 스캔으로 평가할 수 없는 것, 적용 범위 공백, ASV / QSA / CPA 면책 문구 |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | 통제, 상태, 근거(직접 또는 상속), 점검, 발견 사항, 증거 지문과 검증 결과 |
| `05-readiness/<framework>.csv` / `.html` | 적용성 보고서 형식의 준비 상태 시트로, 조직이 직접 채우는 빈 열이 있음 |
| `06-findings.csv`, `06-unmapped-findings.csv` | 발견 사항, 그리고 통제 매핑이 없는 발견 사항 |
| `07-evidence-verification.json` | 모든 증거 파일의 해시 재계산 결과(VERIFIED, MISSING, TAMPERED, REJECTED)와 해시 체인 확인 |
| `08-chain-of-custody.md` / `.json` | 누가 언제 패키지를 만들었는지, 그리고 빈 인계 기록 |
| `09-attributions-and-notices.md` | 프레임워크와 데이터 출처 표기, Apache-2.0 고지 |
| `report-model.json` | 마스킹된 보고서 데이터 |
| `evidence/` | 증거 파일을 포함한 경우에만 |

평가의 `reporting.credentialDisclosure`가 `full`이 아니면 신원은 마스킹됩니다. 마스킹 모드에서는 원본 증거 목록이 빠지고, 대신 마스킹된 사본과 체인 확인 결과가 들어갑니다. README에 그렇게 적혀 있습니다.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 열고(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`) 평가를 고른 다음 **산출물** 카드(레이블 키 `gui.card_deliverables`, 도움말 ID `deliverables`)로 갑니다. **감사인 증거 패키지**(`wiz.pack_title`, 도움말 ID `auditorpack`)에서:

1. **패키지 언어**(`wiz.pack_lang`)를 고릅니다. 통제 ID와 출처 표기 줄은 영어 그대로입니다.
2. 감사인이 필요로 할 때만 **증거 파일 포함**(`wiz.pack_evidence`)을 체크합니다. 체크하면 개인 정보에 관한 경고가 나타납니다.
3. 필요하면 **내 운영자 키로 패키지 서명**(`wiz.pack_sign`)을 체크하고, 키에 암호 문구가 있으면 상자에 입력합니다.
4. **감사인 증거 패키지 만들기**(`wiz.pack_build`)를 누른 다음 **패키지 다운로드**(`wiz.pack_download`)를 누릅니다.

**CLI.** `tools/` 폴더(Python 가져오기 루트)에서 실행하거나, 저장소 루트에서 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| 패키지 만들기 | `python -m axoltek.report.cli auditor-pack <engagement>` |
| 프레임워크와 언어 선택 | `--frameworks ISO-27001-2022,SOC2-TSC --lang fr`를 추가합니다 |
| 압축하지 않은 형태로도 작성 | `--dir <engagement>/report/auditor-pack-review`를 추가합니다(새 폴더 또는 빈 폴더) |
| 증거 파일 포함 | `--include-evidence`를 추가합니다(위의 개인 정보 경고 참고) |
| 서명된 허가 문서 포함 | `--include-authorization-doc`를 추가합니다 |
| 서명 | `--sign --signing-key <operator key PEM>`을 추가합니다. 암호 문구는 `AXOLTEK_KEY_PASSPHRASE` 또는 `--passphrase-stdin`으로 넘깁니다 |

`python -m axoltek.report.auditor_pack <engagement>`도 같은 옵션을 받습니다.

**결과 위치.** 기본값은 `<engagement>/report/auditor-evidence-pack.zip`입니다(GUI는 `auditor-pack-<UTC time>.zip`이라는 이름을 씁니다). 평가 폴더 안에서 zip은 `report/` 아래에만 둘 수 있으며, `evidence/` 아래에는 절대 둘 수 없습니다. 명령은 패키지의 `pack_sha256`을 출력합니다.

**Tier.** Tier 1입니다. 만들기는 로컬 평가 파일을 읽고 패키지만 작성합니다. 네트워크나 대상에 절대 접근하지 않습니다.

## 패키지 검증 (보내기 전, 그리고 감사인 쪽에서)

아직 별도 명령은 없습니다. Python 도우미를 사용하십시오(`tools/`에서).

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

서명자도 확인하려면 운영자의 공개 키 파일을 두 번째 인수로 넘깁니다.

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

결과를 쉬운 말로 읽으십시오.

- `ok: true`와 `pack_sha256_ok: true`: 나열된 모든 파일이 일치하고, 추가되거나 제거된 것이 없으며, 목록의 내용도 바뀌지 않았습니다.
- `mismatched`, `missing`, `unlisted`가 비어 있지 않음: 만들어진 뒤 패키지가 바뀌었습니다. 이 패키지에 의존하지 말고 다시 만드십시오.
- `signature: valid`이고 `key_trusted: true`: 사용자가 제공한 키로 서명되었습니다.
- `signature: valid-embedded-key-unverified`: 목록이 서명 파일 안의 키와 일치합니다. 무결성은 증명하지만 누가 서명했는지는 증명하지 **않습니다**. 별도 채널(전화, 대면)로 운영자와 `key_fingerprint`를 비교하십시오.
- `signature: absent`: 서명 없이 만든 패키지입니다(기본값). 괜찮습니다. 무결성은 별도 채널로 감사인에게 보내는 `pack_sha256`에 달려 있습니다.
- `signature: missing` 또는 `invalid`: 패키지를 신뢰할 수 없는 것으로 취급하십시오.

## 인계

1. 감사인에게 zip 파일을 주고, **다른 채널로** 그 `pack_sha256`(서명했다면 운영자 키 지문도)을 알려 줍니다.
2. `08-chain-of-custody.md`의 빈 인계 기록을 템플릿으로 사용해 인계 내용(전달한 사람, 받은 사람, 날짜, 방법, 패키지 SHA-256)을 기록합니다. 이 기록은 패키지 **밖에** 보관하십시오. 패키지 안의 파일을 하나라도 수정하면 지문이 바뀌어 패키지가 검증에 실패합니다.
3. zip 파일은 **암호화되어 있지 않습니다.** 조직 밖으로 나간다면 암호화하고(예: 7-Zip AES-256 압축 파일이나 감사인의 보안 포털), 압축 파일 비밀번호는 별도 채널로 보내십시오.
4. 준비 상태 시트의 적용성, 근거, 구현 상태 열은 조직이 채우는 것이라고 감사인에게 상기시키십시오.

## 규칙

- "변조 탐지 가능(tamper-evident)"이라는 표현만 쓰십시오. 인증·준수·의견을 주장하지 마십시오.
- 사용자가 감사인에게 필요하다고 확인하지 않는 한 증거 파일은 제외합니다.
- 채팅에서 암호 문구나 비밀번호를 요청하거나 다루지 마십시오.
- 기계 번역된 패키지에는 영어판이 기준이라는 안내가 있습니다. 요약할 때도 이 안내를 유지하십시오.
- 매트릭스의 상태가 무엇을 뜻하는지는 `compliance-framework-mapping` 스킬을 사용하십시오.

자세한 내용: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md)(5절)와
[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)(6.4절).

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
| `wiz.pack_lang` | Language of the pack | 패키지 언어 |
| `wiz.pack_evidence` | Include the evidence files | 증거 파일 포함 |
| `wiz.pack_sign` | Sign the pack with my operator key | 내 운영자 키로 패키지 서명 |
| `wiz.pack_build` | Build auditor evidence pack | 감사인 증거 패키지 만들기 |
| `wiz.pack_download` | Download the pack | 패키지 다운로드 |
<!-- labels:end -->

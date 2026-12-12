<!-- translation: lang=ko source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 개인 정보: 개인 정보 목록, 정보 주체 요청, 보존 (`privacy-dsar-pii-retention`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

평가는 개인 정보를 수집합니다. 개인의 노트북 이름 같은 호스트 이름, 사용자 이름, 관리자 그룹 구성원, 이메일 주소, IP 주소입니다. 뉴질랜드 Privacy Act 2020과 GDPR에서 이는 개인 정보이며, 평가를 수행하는 사람이 이를 보호해야 합니다. 이 스킬은 **평가 폴더에 한해서만** 세 가지 일을 돕습니다.

1. **목록 작성**: 폴더에 어떤 개인 정보가 있고 얼마나 민감한지.
2. **정보 주체 요청**: 한 사람의 정보를 찾고, 요청이 있으면 지웁니다.
3. **보존**: 보존 기간이 끝나면 원시 데이터를 삭제하고 기록을 남깁니다.

이 스킬은 조직이 개인 정보 보호법을 준수하는지 판단하지 않으며, 법률 자문이 아닙니다. 실제 개인의 요청에 대해서는 조직의 개인 정보 보호 책임자가 무엇을 언제까지 제공하거나 지울지 결정합니다(뉴질랜드: 일반적으로 근무일 기준 20일 이내, GDPR: 일반적으로 한 달 이내).

## 시작하기 전에

- 어떤 평가 폴더인지, 그리고 사용자가 그 데이터를 다룰 권한이 있는지 확인하십시오.
- 사용자가 확신하지 못하면 먼저 **사본**으로 작업하십시오. 삭제와 보존 처리는 파일을 바꾸며 되돌릴 수 없습니다.
- 명령은 개인 정보 자체가 아니라 개수와 파일 이름을 출력합니다. 원시 개인 정보 값을 채팅에 출력하지 마십시오. 사용자가 여러분이 특정인의 식별자를 아예 보지 않기를 원하면, 사용자가 자신의 터미널에서 명령을 실행하게 하십시오.

아직 이 작업들을 위한 **GUI 패널은 없습니다.** 명령줄에서 실행합니다. Python 명령은 `tools/` 폴더(Python 가져오기 루트)에서 실행하거나, 저장소 루트에서 `PYTHONPATH=tools`를 설정하십시오.

## 1. 개인 정보 목록 작성 (읽기 전용)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| 등급 | 찾는 것 |
|---|---|
| `TIER_1_CRITICAL` | API 키와 토큰, `password=` 형태의 값, 결제 카드 번호 |
| `TIER_2_HIGH` | 이메일 주소, 뉴질랜드 National Health Index(NHI) 형식의 번호 |
| `TIER_3_OPERATIONAL` | IP 주소, MAC 주소 |

한계를 정직하게 밝히십시오. 이것은 패턴 일치입니다. 사람 이름, 사용자 이름, 호스트 이름은 찾지 **못하며**, 다른 코드를 NHI나 카드 번호로 오인할 수 있고, `.log`와 `.tsv` 파일은 건너뜁니다. 폴더가 깨끗하다는 증거가 아니라 출발점으로 사용하십시오. `TIER_1_CRITICAL`이 하나라도 나오면 비밀 정보가 평문으로 저장되어 있을 수 있다는 뜻입니다. 사용자에게 알리고 `secrets-and-exposure-scanning` 스킬을 따르십시오.

## 2. 정보 주체 요청 (DSAR)

**먼저 검색합니다 (읽기 전용).** 어떤 파일이 그 사람을 몇 번 언급하는지 나열합니다.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

가지고 있는 가장 정확한 식별자(전체 이메일 주소, 전체 사용자 이름)를 사용하십시오. 검색은 대소문자를 구분하지 않는 3자 이상의 텍스트 일치이므로, 짧거나 흔한 단어는 다른 단어 안에서도 일치합니다. 텍스트 파일(`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`, `.csv`, `.tsv`, `.log`)만 읽습니다. 패킷 캡처와 기타 바이너리 파일은 검색되지 않으므로 직접 확인해야 합니다.

**확인된 요청에 대해서만 지우십시오.** 이 작업은 파일을 그 자리에서 바꿉니다. 사용자에게 먼저 검색 결과를 보여 주고, 분명한 "진행" 승인을 받으십시오(데이터를 바꾸므로 Tier 2).

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

하는 일: 일치하는 모든 부분을 `[REDACTED-DSAR]`로 바꾸고 `assets/dsar-erasure-log.json`에 영수증(영수증 ID, 시각, 운영자, 사유, 바뀐 파일, `complete` 또는 `partial`)을 추가합니다. 영수증에는 식별자가 아니라 식별자의 SHA-256 해시가 저장됩니다. 해시는 고정된 솔트를 사용하므로, 식별자를 이미 아는 사람은 그것이 지워진 식별자인지 확인할 수 있습니다. 이 로그도 개인 정보로 취급하십시오.

지우기 전에 사용자에게 경고하십시오.

- **증거 지문이 깨집니다.** 바뀐 증거 파일은 나중에 만드는 감사인 패키지에서 TAMPERED로 표시됩니다. 아직 필요한 감사인 패키지가 있으면 먼저 만들고, 삭제 사실(영수증 ID)을 평가 메모에 기록하십시오.
- **제어 파일.** 검색 결과에 `scope.json`, `approvals.json`, `activity-log.md`가 있으면, 지우는 작업이 허가 기록을 바꾸고 운영자 서명(`scope.json.sig`)을 무효로 만듭니다. 멈추고 사용자에게 그 파일들을 어떻게 처리할지 물어보십시오. 허가 기록은 유지하고 그 이유를 문서화하는 것이 맞는 경우가 많습니다. **삭제 명령은 파일을 건너뛸 수 없습니다. 검색에서 찾은 모든 파일을 다시 씁니다.** 검색 결과에 `scope.json`, `scope.json.sig`, `approvals.json`, `activity-log.md`가 있고 사용자가 허가 기록을 유지하려 한다면, 삭제 명령을 실행하지 **마십시오**. 나열된 다른 파일은 직접(또는 사본에서) 가리고, 그 결정과 바꾼 내용을 평가 메모에 기록하십시오.
- **부분 결과.** `status: partial`은 다시 쓸 수 없었던 파일(UTF-8 / UTF-16 텍스트가 아님)을 나열합니다. 이 파일들은 직접 지워야 합니다.
- **다른 곳의 사본.** 보낸 보고서, 감사인 패키지, 종료 묶음, 백업, 클라우드 동기화 이력은 폴더 밖에 있습니다. 사용자가 처리할 수 있도록 목록으로 정리하십시오.

## 3. 보존 기간 적용

보존 기간은 평가를 만들 때 기록됩니다(`tools/new-engagement.ps1 -RetentionDays <n>`, 기본값 90, `retention.json` 작성).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir`는 평가 폴더 하나이거나 평가 폴더들을 담은 폴더일 수 있습니다. 스크립트는 PATH에 `uv`가 있어야 합니다(프로젝트의 해시 고정 런타임으로 Python을 실행합니다). `-Operator`와 폴더 경로에 아포스트로피를 넣지 마십시오.

사실대로 설명할 수 있도록, 적용 작업이 하는 일을 정리합니다.

- `evidence/`와 `assets/`의 원시 캡처 파일만 삭제합니다: `*.pcap`, `*.cap`, `*.dmp`, `*.raw`, 그리고 이름에 `unmasked`가 들어간 파일. 발견 사항, 보고서, 활동 로그, 폴더의 나머지는 남습니다. 평가 전체를 제거하려면 종료 절차를 사용하십시오(`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`, 데이터 처리 안내서 참고).
- `retention-destruction-record.json`을 작성합니다: 삭제된 것, 삭제할 수 없었던 파일, 그리고 남겨 둔 보고서, 증거 목록, 범위의 SHA-256 해시. `tombstone_signature` 필드는 단순한 SHA-256 지문이며 암호학적 서명이 **아닙니다**. 서명되었다고 설명하지 마십시오.
- 파일 삭제는 논리적 삭제입니다. 휴지통, 클라우드 버전 기록, SSD 잔여 데이터, 백업은 여전히 데이터 처리 안내서의 수동 단계가 필요합니다.

**알려진 한계 (사용자에게 알리십시오).** 스크립트는 파기 기한을 `scope.json`(`retention.destroyBy`, `retention.retentionDays` 또는 `destroyBy`)에서 읽습니다. `new-engagement.ps1`이 기한을 기록하는 `retention.json`은 아직 읽지 **않습니다**. `scope.json`에 날짜가 없으면 스크립트는 `createdAt` / `startDate`를, 그것도 없으면 폴더의 마지막 수정 시각에 90일을 더한 값을 사용합니다. 폴더 시각을 쓰는 경우에는 평가 최상위 폴더에서 파일이 추가되거나 제거될 때마다 날짜가 뒤로 밀리므로, 평가가 무기한 ACTIVE 상태로 남을 수 있고 시험 실행이 어제보다 더 늦은 날짜를 보여 줄 수도 있습니다. 스크립트가 `retention.json`을 읽게 될 때까지는 `scope.json`에 `"retention": {"destroyBy": "<date from retention.json>"}`을 추가하거나(이는 `scope.json`을 바꾸므로 운영자 서명을 다시 해야 합니다), 날짜를 직접 관리하십시오. 적용하기 전에 항상 시험 실행의 날짜를 `retention.json`과 비교하십시오. 평가 하나의 날짜를 직접 확인하려면:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Axoltek으로 실행하기

**GUI 경로.** 아직 없습니다. 명령줄 전용입니다(위 참고). GUI의 감사인 패키지(`auditor-evidence-pack` 스킬)는 기본적으로 증거 파일을 제외하므로, 보내는 자료에 개인 정보가 들어가지 않습니다.

**명령줄.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>`는 보존 기간 점검을 실행합니다. `-DryRun:$false`를 붙이지 않으면 시험 실행일 뿐이며, 각 평가의 남은 일수와 삭제될 파일 수를 보여 주기만 하고 아무것도 지우지 않습니다. 이 스크립트에는 PowerShell 7과 `uv`가 필요합니다(3절 참고).

**결과 위치.** 목록 작성과 검색은 화면에만 출력합니다. 삭제는 `<engagement>/assets/dsar-erasure-log.json`(기존 로그를 읽을 수 없으면 날짜가 붙은 새 로그)을 작성합니다. 보존 처리는 `<engagement>/retention-destruction-record.json`을 작성합니다.

**Tier.** 목록 작성, 검색, 보존 시험 실행은 Tier 1(읽기 전용, 로컬)입니다. 삭제와 보존 적용은 로컬 데이터를 바꾸거나 지우므로 Tier 2로 취급하십시오. 무엇이 바뀔지 정확히 보여 주고 명시적인 "진행"을 기다리십시오. 어느 것도 네트워크나 대상에 접근하지 않습니다.

**결과 확인 방법.** 삭제 후 검색을 다시 실행하면 아무것도 찾지 않아야 합니다. 적용 후 `retention-destruction-record.json`을 열어 `purge_failures`가 비어 있는지 확인하십시오.

## 규칙

- 평가 데이터만 다룹니다. 이 도구로 고객 시스템의 데이터를 검색, 복사, 삭제하지 마십시오.
- 채팅에는 개수와 파일 이름만 출력하고, 원시 개인 정보는 절대 출력하지 마십시오.
- 삭제와 적용은 검색이나 시험 실행 뒤에 명시적인 확인이 필요합니다.
- 출력을 법적 준수 판단으로 설명하지 마십시오.
- 서류 작업용 템플릿: `docs/templates/dpia_template.md`, `docs/templates/gdpr_art30_record.md`, `docs/templates/nz_privacy_act_breach_procedure.md`.

자세한 내용: `docs/DATA-HANDLING.md`(2, 4, 5절)와 `docs/LEGAL.md`.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
<!-- labels:end -->

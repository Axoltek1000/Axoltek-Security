<!-- translation: lang=ko source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 데이터베이스 및 데이터 보안 상태 관리(DSPM)

데이터베이스는 기업의 가장 중요한 자산을 담고 있습니다. 인증 없는 Redis나 Elasticsearch 노드 하나,
인터넷에 노출된 SQL 수신 포트 하나, `xp_cmdshell`이 켜진 권한 과도한 서비스 계정 하나만으로도
공격자는 애플리케이션 계층의 통제를 우회해 고객 및 재무 기록을 대량으로 바로 유출할 수 있습니다.

**사전 조건:** `scope-and-authorization`을 통과했고 `safety-ruleset`에 따라 작업합니다.

## Tier 1 — 자율 읽기 전용 검색 및 구성 검토
1. **네트워크 수신 포트와 노출 스윕:**
   - 범위 안의 VLAN과 클라우드 서브넷에서 도달할 수 있는 데이터베이스 포트를 식별합니다: MSSQL
     (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS (`:1521`), MongoDB
     (`:27017`), Redis (`:6379`), Memcached (`:11211`), Elasticsearch/OpenSearch (`:9200/:9300`),
     Cassandra (`:9042`), CouchDB (`:5984`), ClickHouse (`:8123/:9000`).
   - 엄격히 허용 목록에 있는 애플리케이션 계층 서브넷이 아니라 신뢰할 수 없는 세그먼트(게스트/IoT
     VLAN, 일반 사용자 워크스테이션, 공개 인터넷 `0.0.0.0/0`)에서 도달할 수 있는 데이터베이스 수신
     포트를 모두 표시합니다.
2. **저장 시 및 전송 중 암호화:**
   - 클라이언트 연결에 TLS 1.2/1.3이 강제되는지 확인합니다(`encrypt=true` / `sslmode=verify-full`).
   - SQL Server의 투명한 데이터 암호화(TDE) 상태(`sys.dm_database_encryption_keys`), RDS/Cloud SQL
     스토리지 암호화를 확인하고, 데이터베이스 백업 파일(`.bak`, `.sql`, `.dump`)이 암호화되어 일반
     파일 공유와 분리되어 있는지 확인합니다.
3. **ID, 권한, 위험한 기능 관리 상태:**
   - 애플리케이션 워크로드가 공유 `sa`, `postgres`, `root`, `admin`을 사용하는지 감사합니다.
   - SQL Server에서 `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries`, 신뢰할
     수 없는 `CLR` 어셈블리가 꺼져 있는지 확인하고, `sysadmin` 역할 구성원과 연결된 서버(Linked
     Servers)를 감사합니다.
   - 클라우드 데이터 웨어하우스(Snowflake, BigQuery, Databricks, Redshift)에서 사람 사용자의 MFA 강제,
     서비스 주체의 키 쌍/OIDC 인증, 개인정보/PCI 열의 행 수준 보안(RLS) / 동적 데이터 마스킹을
     확인합니다.

## Tier 2 — 운영자가 승인한 검증
`approvals.json`에 운영자의 명시적 승인이 필요합니다.
1. **인증 없음 및 기본 자격 증명 핸드셰이크 확인:**
   - 안전한 1회 시도 읽기 전용 프로토콜 핸드셰이크(예: Redis `INFO`, MongoDB `serverStatus`,
     Elasticsearch 클러스터 메타데이터)를 수행해 인증 없는 접근이 허용되는지 확인합니다. 테이블 행을
     절대 추출하거나, 수정하거나, 샘플링하지 마십시오.

## Tier 3 — 엄격히 제한된 최종 보안 강화 및 DAM 텔레메트리 검토
관리자 + CISO의 이중 서명, SOC 통지, 변경 기간이 필요합니다.
1. **데이터베이스 활동 모니터링(DAM)과 SIEM 경보 확인:**
   - 지정된 합성 허니팟 테이블에 무해한 카나리 쿼리를 실행하거나 승인된 권한 상승 실패
     (`EXECUTE AS`)를 일으켜, Database Audit Logs / Defender for SQL / Guardium이 높은 심각도의 경보를
     SOC에 실시간으로 전달하는지 확인합니다.

## 프레임워크 참조
- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (Data Protection — 3.3, 3.6, 3.10, 3.11), Control 4 (Secure Configuration), Control 6 (Access Control Management)
- **NIST CSF 2.0:** `PR.DS-01` (Data-at-rest protection), `PR.DS-02` (Data-in-transit protection), `PR.AA-05` (Least privilege)
- **NZISM & ASD Essential Eight:** 데이터베이스 보안 강화, 암호화 보호, 관리자 권한 제한

## Axoltek으로 실행하기

**Tier:**
- Tier 1 (자동): 일반 평가가 네트워크 검색으로 열린 데이터베이스 포트를 찾습니다. 또한 Axoltek을
  실행하는 컴퓨터의 데이터베이스 수신 포트를 나열해 `assets/database-posture.json`에 저장합니다.
- Tier 2 `T2-DB-HANDSHAKE-01`: 스캐너에서 대상의 1433, 5432, 6379 포트가 응답하는지 확인합니다.
  로그인하지 않습니다.
- Tier 2 `T2-DB-RUNTIME-PRIV-01`: 위험한 런타임 권한(FILE/SUPER와 `secure_file_priv`, `xp_cmdshell`,
  CLR, `sysadmin`, superuser, `pg_execute_server_program`, CREATE ANY DIRECTORY)에 대한 **자격 증명
  기반** 읽기 전용 검토입니다. 설치된 `mysql`, `sqlcmd`, `psql`, `sqlplus` 클라이언트를 통해 SELECT와
  SHOW 쿼리만 실행합니다.
- `T3-DB-CANARY-01`(Tier 3)은 `deception/`에 허니토큰을 계획만 하며, 운영자가 SOC 결과를 기록할
  때까지 `NOT_EXECUTED`로 남습니다.

TDE, 웨어하우스 MFA, 행 수준 보안 점검은 **방법론만 제공합니다.**

**자격 증명 (Tier 2):** 데이터베이스 소유자가 읽기 전용 계정을 제공합니다. 각 연결을
`<engagement>/dbpriv/connections.json`에 기술합니다(`name`, `engine` = mysql/mssql/postgres/oracle,
`host`, `port`, `user`, `passwordEnv`, 선택 사항 `appUsers`). 이 파일에는 환경 변수의 **이름**만
들어가며, 비밀번호는 절대 들어가지 않습니다. 운영자는 실행을 시작하기 전에 자신의 터미널에서 그
변수를 설정하며, 비밀번호가 셸 기록에 남지 않도록 다음과 같이 입력합니다:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
변수는 그 터미널을 닫으면 지워집니다. 비밀번호를 스크립트나 PowerShell 프로필에 절대 넣지 마십시오.
사용자에게 이 채팅에서 비밀번호를 입력하거나 공유하라고 절대 요청하지 말고, 파일이나 명령줄에도 절대
넣지 마십시오. Axoltek은 비밀번호를 클라이언트의 환경 변수(sqlplus는 stdin)로 클라이언트에 전달하고,
저장된 출력에서 제거합니다.

**GUI 경로:** "02 · 실행 Tier & 거버넌스" 카드(레이블 키 `gui.card_tier`, help id `tier`)에서 "통제된
능동 검증"(`gui.tier2_desc`)을 선택한 다음, "승인하는 Tier-2 작업 (기본적으로 승인된 항목
없음)"(`gui.legend_t2`, help id `tier.tasks`) 아래에서 `T2-DB-HANDSHAKE-01` 및/또는
`T2-DB-RUNTIME-PRIV-01`에 체크합니다. "보안 평가 실행"(`gui.btn_run`, help id `run.controls`)을
누릅니다. 비밀번호 환경 변수는 GUI를 시작하는 터미널(`tools/easy-run.ps1 -Gui`)에서 설정되어 있어야
합니다.

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
`tools` 폴더에서 실행하는 도우미:
- `python -m axoltek.dbpriv queries --engine postgres --sql`은 정확한 읽기 전용 쿼리를 보여 주므로,
  데이터베이스 소유자가 먼저 검토할 수 있습니다.
- `python -m axoltek.dbpriv plan --engagement <engagement>`은 `connections.json`을 확인하고, 접속하지
  않은 채 각 클라이언트가 어떻게 호출될지 보여 줍니다.
- `python -m axoltek.dbpriv report --engagement <engagement>`은 저장된 원시 출력을 다시 채점합니다.

**결과 저장 위치:** 원시 클라이언트 출력과 상태 파일은 `dbpriv/raw/`, 채점된 검토는
`findings/db-runtime-privileges.json`, Tier 2/3 기록은 `assets/tier23-validation-results.json`, 보고서는
`report/posture-report.html`.

**확인 방법:** 각 권한 점검은 `pass`, `fail`, `not_assessed` 중 하나입니다. `dbpriv/raw/*.status`에
`client_missing`이나 `password_env_missing` 같은 상태와 함께 `NOT_EXECUTED`인 작업은 그 데이터베이스가
**평가되지 않았다**는 뜻입니다. 어느 데이터베이스가 왜 그런지 사용자에게 알리십시오.
`T2-DB-HANDSHAKE-01`에서 열린 포트는 포트에 도달할 수 있다는 뜻일 뿐, 비밀번호 없이 로그인을 받는다는
뜻이 아닙니다.

발견 사항을 ISO 27001, SOC 2, PCI DSS, 개인정보 보호법에 대응시키려면 "04 · 산출물 & 경영진 허브"
카드(`gui.card_deliverables`, help id `deliverables`)의 "보고서의 프레임워크"(`wiz.fw_title`, help id
`frameworks`)를 사용하십시오. 감사인을 위해서는 "감사인 증거 패키지"(`wiz.pack_title`, help id
`auditorpack`)를 만들거나, `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`을
실행합니다. 이 대응은 안내일 뿐이며, 절대 인증이나 준수라고 설명하지 마십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 통제된 능동 검증 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->

<!-- translation: lang=zh-Hant source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 資料庫與資料安全態勢管理（DSPM）

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

資料庫存放著企業最重要的資產。只要一個未經驗證的 Redis 或 Elasticsearch 節點、一個暴露在網際網路上的 SQL 監聽服務，或一個啟用了 `xp_cmdshell` 且權限過大的服務帳戶，攻擊者就能繞過應用程式層的控制措施，直接大量竊取客戶與財務紀錄。

**前提條件：**已通過 `scope-and-authorization`，並在 `safety-ruleset` 的約束下作業。

## Tier 1——自主唯讀的探索與設定審查
1. **網路監聽服務與暴露面掃描：**
   - 找出範圍內各 VLAN 和雲端子網路中可連線的資料庫連接埠：MSSQL（`:1433`、`:1434`）、PostgreSQL（`:5432`）、MySQL/MariaDB（`:3306`）、Oracle TNS（`:1521`）、MongoDB（`:27017`）、Redis（`:6379`）、Memcached（`:11211`）、Elasticsearch/OpenSearch（`:9200/:9300`）、Cassandra（`:9042`）、CouchDB（`:5984`）以及 ClickHouse（`:8123/:9000`）。
   - 標記任何可從不受信任網段（訪客／IoT VLAN、一般使用者工作站，或公開網際網路 `0.0.0.0/0`）連線，而不是僅限於嚴格允許清單中應用程式層子網路的資料庫監聽服務。
2. **靜態與傳輸中的加密：**
   - 確認用戶端連線強制使用 TLS 1.2/1.3（`encrypt=true`／`sslmode=verify-full`）。
   - 檢查 SQL Server 的透明資料加密（TDE）狀態（`sys.dm_database_encryption_keys`）、RDS／Cloud SQL 儲存加密，並確保資料庫備份檔案（`.bak`、`.sql`、`.dump`）已加密，且與一般檔案共用區隔離。
3. **身分、權限與危險功能的衛生：**
   - 稽核應用程式工作負載是否共用 `sa`、`postgres`、`root` 或 `admin` 帳戶。
   - 在 SQL Server 上，確認 `xp_cmdshell`、`Ole Automation Procedures`、`Ad Hoc Distributed Queries` 和不受信任的 `CLR` 組件都已停用，並稽核 `sysadmin` 角色成員和連結的伺服器（Linked Servers）。
   - 在雲端資料倉儲（Snowflake、BigQuery、Databricks、Redshift）上，確認人類使用者強制使用 MFA、服務主體使用金鑰組／OIDC 驗證，以及 PII／PCI 欄位已套用資料列層級安全性（RLS）／動態資料遮罩。

## Tier 2——經操作員核准的驗證
需要操作員在 `approvals.json` 中明確核准：
1. **未經驗證與預設認證資訊的交握檢查：**
   - 進行安全、只嘗試一次的唯讀通訊協定交握（例如 Redis `INFO`、MongoDB `serverStatus`、Elasticsearch 叢集中繼資料），確認是否允許未經驗證的存取。絕不擷取、修改或抽樣資料表中的資料列。

## Tier 3——嚴格受限的最終強化與 DAM 遙測審查
需要管理員 + CISO 雙重簽核、通知 SOC，並在變更時段內進行：
1. **資料庫活動監控（DAM）與 SIEM 警示驗證：**
   - 對指定的合成蜜罐資料表執行一次無害的誘餌查詢，或觸發一次經授權、會失敗的權限提升（`EXECUTE AS`），確認資料庫稽核記錄／Defender for SQL／Guardium 會即時把高嚴重性警示轉送給 SOC。

## 框架參考
- **CIS Benchmarks：**CIS Microsoft SQL Server、CIS PostgreSQL、CIS MongoDB、CIS AWS/Azure/GCP Database Services
- **CIS Controls v8：**Control 3（資料保護——3.3、3.6、3.10、3.11）、Control 4（安全設定）、Control 6（存取控制管理）
- **NIST CSF 2.0：**`PR.DS-01`（靜態資料保護）、`PR.DS-02`（傳輸中資料保護）、`PR.AA-05`（最小權限）
- **NZISM 與 ASD Essential Eight：**資料庫強化、密碼學保護，以及受限的管理權限

## 使用 Axoltek 執行

**層級：**
- Tier 1（自動）：一般評估會透過網路探索找出開放的資料庫連接埠。它也會列出執行 Axoltek 的這台電腦上的資料庫監聽服務，並儲存在 `assets/database-posture.json` 中。
- Tier 2 `T2-DB-HANDSHAKE-01`：從掃描器檢查目標上的 1433、5432 和 6379 連接埠是否有回應。它不會登入。
- Tier 2 `T2-DB-RUNTIME-PRIV-01`：對危險的執行階段權限（FILE/SUPER 與 `secure_file_priv`、`xp_cmdshell`、CLR、`sysadmin`、超級使用者、`pg_execute_server_program`、CREATE ANY DIRECTORY）進行**需登入**的唯讀審查。它只透過已安裝的 `mysql`、`sqlcmd`、`psql` 或 `sqlplus` 用戶端執行 SELECT 和 SHOW 查詢。
- `T3-DB-CANARY-01`（Tier 3）只會在 `deception/` 中規劃一個蜜標，並在操作員記錄 SOC 的結果之前維持 `NOT_EXECUTED`。

TDE、資料倉儲 MFA 和資料列層級安全性的檢查**僅為方法論**。

**認證資訊（Tier 2）：**由資料庫擁有者提供一個唯讀帳戶。在 `<engagement>/dbpriv/connections.json` 中描述每個連線（`name`、`engine` = mysql/mssql/postgres/oracle、`host`、`port`、`user`、`passwordEnv`，以及選用的 `appUsers`）。這個檔案只存放環境變數的**名稱**，絕不存放密碼。操作員在開始執行前，於自己的終端機中設定該變數，並輸入以下內容，讓密碼絕不會進入 shell 歷程記錄：
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`。
關閉該終端機後，變數就會被清除。絕不要把密碼放在指令碼或 PowerShell 設定檔中。絕不要要求使用者在這個對話中輸入或分享密碼，也絕不要把密碼寫進檔案或命令列中。Axoltek 會透過用戶端的環境變數（sqlplus 則透過 stdin）把密碼傳給用戶端，並從儲存的輸出中移除它。

**圖形介面路徑：**在「02 · 執行層級與治理」卡片（標籤鍵 `gui.card_tier`，說明 ID `tier`）中選擇「受控主動驗證」（`gui.tier2_desc`），然後在「您核准的 Tier-2 任務（預設不核准任何項目）」（`gui.legend_t2`，說明 ID `tier.tasks`）下勾選 `T2-DB-HANDSHAKE-01` 和／或 `T2-DB-RUNTIME-PRIV-01`。按「執行安全評估」（`gui.btn_run`，說明 ID `run.controls`）。密碼環境變數必須在啟動圖形介面的終端機中設定（`tools/easy-run.ps1 -Gui`）。

**CLI：**`tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`。
輔助指令，在 `tools` 資料夾中執行：
- `python -m axoltek.dbpriv queries --engine postgres --sql` 會顯示確切的唯讀查詢，讓資料庫擁有者可以先行審閱。
- `python -m axoltek.dbpriv plan --engagement <engagement>` 會檢查 `connections.json`，並顯示每個用戶端將如何被呼叫，但不會連線。
- `python -m axoltek.dbpriv report --engagement <engagement>` 會對已儲存的原始輸出重新評分。

**結果存放位置：**用戶端的原始輸出和狀態檔案在 `dbpriv/raw/`；評分後的審查結果在 `findings/db-runtime-privileges.json`；Tier 2／3 紀錄在 `assets/tier23-validation-results.json`；報告在 `report/posture-report.html`。

**如何檢查：**每一項權限檢查的結果為 `pass`、`fail` 或 `not_assessed`。若任務為 `NOT_EXECUTED`，且 `dbpriv/raw/*.status` 中的狀態為 `client_missing` 或 `password_env_missing` 等，代表該資料庫**未評估**。請告訴使用者是哪一個資料庫以及原因。`T2-DB-HANDSHAKE-01` 顯示連接埠開放，只代表該連接埠可以連線，並不代表它接受不需密碼的登入。

若要把發現事項對應到 ISO 27001、SOC 2、PCI DSS 或某部隱私法規，請在「04 · 交付成果與主管中心」卡片（`gui.card_deliverables`，說明 ID `deliverables`）中使用「Frameworks in the report」（報告中的框架；`wiz.fw_title`，說明 ID `frameworks`）。若要提供給稽核人員，請建立「Auditor evidence pack」（稽核證據包；`wiz.pack_title`，說明 ID `auditorpack`），或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`。這種對應僅供參考，絕不可描述為認證或合規。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 執行層級 |
| `gui.tier2_desc` | Controlled Active Validation | 受控主動驗證 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您核准的 Tier-2 任務（預設不核准任何項目） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 任務核准 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 執行、緊急停止與重新開始 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
| `help.auditorpack.title` | Auditor evidence pack | 稽核證據包 |
<!-- labels:end -->

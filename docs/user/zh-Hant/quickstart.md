<!-- translation: lang=zh-Hant source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# 快速入門 — 您的第一次評估

從零開始到產生第一份報告。這是引導式的流程；完整的參考資料在 [完整指南](../../GUIDE.md) 中，以淺顯文字撰寫的使用者指南則在 [`docs/user/`](../README.md) 中。**未經授權，請勿執行任何主動步驟** — 步驟 3 就是強制執行這項規則的關卡。

一般使用不需要主控台、檔案或指令。按兩下 `easy-gui.bat`（Windows）或啟動 `./easy-gui.sh`（macOS、Linux）：核准、測試目標、測試時段和 Tier 3 確認都在應用程式中輸入。應用程式透過一個私人登入連結（`http://127.0.0.1:PORT/?auth=...`）開啟，該連結只能使用一次，5 分鐘後失效；如需再次登入（瀏覽器已關閉，或連結已使用或已過期），請再次按兩下 `easy-gui.bat`（或啟動 `./easy-gui.sh`）：應用程式會在瀏覽器中以已登入狀態開啟。下文標有「進階」的編號章節是給以指令碼操作 Axoltek 的人員使用的主控台流程。

**開始之前：資料會存放在哪裡。** 委託資料（掃描、證據、報告）會寫入委託資料夾。如果這個儲存庫位於 OneDrive（包括 Windows 將「文件」或「桌面」透過「已知資料夾移動」移入的情況）、Dropbox、iCloud Drive 或 Google Drive 中，GUI 會改用一個私人的本機資料夾（Windows 上為 `%LOCALAPPDATA%\Axoltek\engagements\...`，macOS 上為 `~/Library/Application Support/Axoltek/engagements/...`，Linux 上為 `~/.local/share/axoltek/engagements/...`），並在 **目標委託資料夾** 中顯示為 *Local: ...*。如果執行因 *委託資料夾正在同步到雲端* 而被封鎖，請按 **使用本機資料夾（建議）**（只要按一下），或者，只有在合約允許使用該雲端時，才以記錄下來的理由覆寫。請參閱 [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md)。

**從 GUI 安裝掃描工具。** 只有在這台電腦確實能夠安裝該工具時，**安全工具** 卡片才會顯示 **安裝**（例如透過 winget，或者當工具在 `tools/tools.json` 中有固定版本時，透過經過總和檢查碼驗證的官方發行版本，這比 Scoop 更優先）；進度、結果和記錄會顯示在工具下方，完成後會重新偵測該工具。每個工具都有一個 **i** 按鈕，提供適用於您作業系統、可直接複製貼上的步驟、官方來源、工具的授權條款，以及供應鏈安全檢查清單。Axoltek 絕不會替您安裝套件管理員。發行版本的二進位檔會放到 `~/.axoltek-tools/bin`，Axoltek 自己的指令碼會把它加入其 PATH；如果您想在終端機中執行這些工具，請把它加入您自己的 PATH。每個 winget、pipx/pip、PowerShell Gallery、Go、git 和官方下載項目都固定在經過審查的版本，因此任何安裝都不會額外要求確認「未固定版本」（apt、snap、brew、Chocolatey 和 Scoop 會安裝其管道所提供的版本）。在 Windows 上，**Nmap** 會從其經過簽章檢查的官方安裝程式安裝：它的視窗需要您點按並核准系統管理員權限（請保持勾選 Npcap），而 **ZAP**（winget）也會要求系統管理員核准；GUI 會在這兩者之前先提醒您。一鍵下載發行版本**僅限 Windows**：在 macOS 和 Linux 上，卡片會註明這一點，**安裝** 會使用 Homebrew、apt、snap、pipx 或 Go，而 **i** 按鈕會提供經過總和檢查碼驗證的下載步驟（請參閱 `INSTALL.md`）。在 Linux 上，Nikto 和 testssl.sh 會先從其固定的 git 標籤安裝（並在 `~/.axoltek-tools/bin` 中建立啟動器）；只有在無法使用 git 時，才會改用 apt。Linux 上的 Lynis 只會從發行版的套件安裝，因為它的稽核是以 root 身分執行：如果沒有 root 權限，請自行執行 `sudo apt-get install -y lynis`（**i** 按鈕也會顯示另一種選用的手動安裝方式：以 root 身分將較新的發行版本安裝到 `/opt/lynis`）。

---

## 一般使用：在應用程式中完成

1. **01 範圍與委託**：接受可接受使用政策，在「測試什麼」中新增要測試的網路或電腦（或在「待處理範圍提案」中接受它們），新增絕不能觸碰的內容，選擇並確認「測試時段」，然後輸入核准人的姓名，勾選核取方塊並按下 **套用授權**。
2. **準備好執行了嗎？** 會列出仍缺少的內容。每一項都有一個按鈕，可帶您到正確的位置；在清單完整之前，開始按鈕會保持關閉。
3. **02 執行層級**：首次執行請保持 Tier 1。Tier 2 需逐一勾選您核准的工作；Tier 3 需要在應用程式中完成三項具名確認。
4. 按下 **執行安全評估**。如果評估在風險較高的步驟前詢問，請在 **等待核准** 中以您的姓名作出決定。
5. **04 交付成果**：開啟報告。**比較兩次執行** 會顯示自上次執行以來的變化。

用於其他電腦的指令（例如為憑證檢查準備 Windows 電腦的指令）由應用程式產生，並已填好您的值，可直接複製。

## 進階：0. 檢查您的電腦 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
這會回報您的 PowerShell 版本、套件管理員、已安裝哪些工具，以及報告引擎需要的 Python 套件（jinja2、jsonschema、cryptography）能否匯入。如果您沒有任何套件管理員，請安裝一個（scoop 或 chocolatey），並安裝一次 Python 套件（虛擬環境是選用的，但建議使用）：

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **出現「running scripts is disabled on this system」（此系統已停用指令碼執行）？** Windows 預設會封鎖未簽署的本機指令碼。您可以只為您自己的使用者允許它們：
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`，或者在不變更原則的情況下執行單一指令碼：`powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`。
> 如果檔案來自下載的 ZIP，也請在這個資料夾中執行一次
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File`。

## 進階：1. 安裝您需要的工具 <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
依照您的範圍需求加入更多類別（`recon`、`cloud`、`identity`、…）。只有免費/開放原始碼的工具會自動安裝。*（Linux/macOS：`tools/install.sh --list`。）*

## 進階：2. 取得授權並建立委託架構 <!-- advanced -->

確認您已取得簽署的授權（請參閱 `scope-and-authorization` 技能），然後：

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
這會建立 `engagement/`，其中包含 `scope.json`、`scope.md`、`state.md`、各個資料夾，以及一份空白的發現事項範本。**現在請編輯 `engagement\scope.json`** — 把每一個範例值都換成您真實且已獲授權的範圍內／範圍外位址範圍、時段、速率上限和揭露政策。

> `engagement/` 是刻意被 git 忽略的 — 它的資料絕對不可以提交。
> 也請填寫 `scope.md` 中的「資料處理、保存與 AI 處理」區塊。

## 進階：3. 驗證範圍（安全關卡） <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
繼續之前，請修正每一個 **失敗**（FAIL）項目（無效的 CIDR、已經過去的時段，或沒有指名核准人的 `values`/`full` 揭露模式）。警告僅供參考。

**公開目標需要所有權證明**（私人／家用位址範圍則永遠不需要）：

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
證明會快取 30 天。若要使用 nuclei 的頻外（out-of-band）檢查，請執行您自己的 interactsh 伺服器（`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` 會顯示計畫），並在 `scope.json` 中加入 `"oast": {"server": "https://oast.example.org"}`；如果沒有設定，防護機制會加上 `-ni`，因此絕不會使用任何第三方回呼伺服器。

## 進階：4. 先規劃，再執行唯讀偵察 <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
每一道指令都會經過範圍防護機制，它會拒絕範圍外的目標、破壞性的旗標、已過期的時段，或 `STOP` 檔案。結果會存放在 `engagement\assets\`；每個動作都會記錄到 `engagement\activity-log.md`。

> **緊急煞車：** 在 `engagement\` 中放一個名為 `STOP` 的檔案（或在 GUI 中按 **緊急停止**），即可停止一切。這個旗標會一直存在，直到有人手動移除為止；只要它存在，新的執行就會被拒絕。請確認已經沒有任何東西在執行，然後再刪除它（或在 GUI 中使用 **清除 STOP 旗標**）。

### 捷徑：引導式啟動器（`tools\easy-run.ps1`）

`easy-run.ps1` 包辦了步驟 2–7。只有在尚未有該檔案時，它才會建立一份*建議的* `scope.json`（它絕不會覆寫您的檔案）。每當它建立或取代 `scope.json`（自動建立或使用 `-ScopeTemplate`）時，它都會在執行任何東西之前停下來，讓您檢閱並填寫 `authorizedBy`；然後不加 `-ScopeTemplate` 再執行一次。如果已經存在 `scope.json`，自動建立的建議會改寫入 `scope.proposed.json`；請自行比較，並手動複製您想要的內容。AI 綜整**預設為關閉**（`-AiProvider none`；`auto` = 僅限本機 Ollama；雲端供應商還需要 `scope.reporting.aiProcessing` 同意以及 `-IAcknowledgeThirdPartyTransfer`）。

不帶參數按兩下 `easy-run.bat`（或執行 `./easy-run.sh`）會開啟 Axoltek 應用程式，而不是這個主控台啟動器：核准、目標、禁止觸碰清單、測試時段和 Tier 3 確認都在應用程式中填寫，其「**可以執行了嗎？**」清單會顯示仍然缺少的內容，並提供 **修正** 按鈕。要使用這裡介紹的主控台啟動器，請加上 `--console`（例如 `easy-run.bat --console -Tier 1`）或任何啟動器參數，例如 `-Tier 2`（`tools\easy-run.bat` 的行為相同，為舊的捷徑而保留）。如果主控台執行因問題而停止，視窗會保持開啟，方便您閱讀訊息；每次拒絕還會輸出一行 `AXOLTEK-BLOCK: <rule-id>`，與應用程式清單使用的識別碼相同。

啟動器的結束代碼（以及 GUI 狀態）代表的意思：

| 結束代碼 | GUI 狀態 | 意思／下一步 |
|---|---|---|
| `0` | `COMPLETED` | 執行完成。請閱讀摘要：被拒絕的工作和未測試的區域都會列出，不會被隱藏。 |
| `2` | `FAILED` | 在任何東西執行之前就被政策拒絕，例如委託已超過其 `retention.json` 的銷毀期限。請用 `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` 結案；只有人員才能變更 `destroyBy`，而且只有在合約允許時才可以。 |
| `3` | `STOPPED` | `STOP` 旗標停止了執行；AI 綜整和報告產生都已略過。只有在確認已經沒有任何東西在執行之後，才清除該旗標。 |
| `4` | `NEEDS_REVIEW`（*需要檢閱範圍*） | `scope.json` 已被建立或取代（自動建立或預設範本）。請檢閱目標、排除項目和時段，設定 `authorizedBy`，然後再執行一次。 |
| `5` | `FAILED` | 委託資料夾位於雲端同步的資料夾中（DOM-15）。請使用本機的委託資料夾（GUI：**使用本機資料夾（建議）**；命令列：在 `docs/DATA-HANDLING.md` 所述的個人使用者資料夾下指定 `-EngagementDir`），或者如果合約允許使用該雲端，傳入 `-AllowCloudSync "<reason, 10+ characters>"`。僅是儲存庫本身有同步，並不會造成封鎖。 |
| 其他非零值 | `FAILED` | 某個關卡或步驟失敗；訊息會說明是哪一個（例如核准人仍是預留位置，或缺少 Tier-3 旗標）。 |

在一次執行中，被範圍防護機制拒絕的工作會列為 `DENIED`（防護機制結束代碼 `2`）；工具本身以代碼 2 結束時，則會列為 `FAILED (tool exit 2)`（防護機制結束代碼 `10`），因此使用方式錯誤絕不會被回報為政策拒絕。

Tier 2 和 3 **只核准指名的工作**。請先規劃，然後把核准人確認過的工作 ID 以一個逗號分隔的字串傳入（`ALL` 會被拒絕；不明的 ID 會停止執行；互動模式會列出已知的 ID 並詢問您）：

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

如果沒有提供工作 ID，就不會核准任何新的工作，只會執行 `approvals.json` 中已經核准且尚未過期的工作（Tier 2：24 小時，Tier 3：4 小時）。

Tier 3 沒有任何預設值。請明確傳入每一項核准 — 系統管理員和 CISO 必須是不同的人 — 並指名 Tier-3 工作：

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
在此之前，必須有人手動編輯 `engagement\scope.json`，將 `tier3Governance.enabled`、`socNotified` 和 `isolatedOrHardenedTargetConfirmed` 設為 `true` — 啟動器只會檢查它們，否則就會以安全的方式失敗（fail closed）。它寫出的可列印紀錄是一份*由操作人員聲明的*核准紀錄，不是經過驗證的簽章，也不是合規證書；而且只有在執行器接受了 Tier-3 核准之後才會寫出（被拒絕的核准不會留下任何紀錄）。

### 選用：下載弱點資料（最好在執行前下載；之後即可離線運作）

為了明確告訴您一台電腦是否缺少某項修正，Axoltek 會使用來自 Microsoft（MSRC）、OSV.dev（Linux 發行版）和 endoflife.date 的廠商資料。這些資料並未隨附於 Axoltek；您可以自行選擇何時下載。在 GUI 中，按弱點資料的下載按鈕（狀態列會顯示每個來源有多舊）。在命令列中：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
這些檔案會保存在這台電腦上的 `data\intel-cache\msrc\`、`osv\` 和 `eol\` 中，絕不會被提交或匯出。只會下載大量的整批檔案，因此不會傳送任何您的電腦或軟體清單。之後，比對作業會**離線**執行。若要在不連線到任何電腦的情況下，用較新的資料重新檢查先前的掃描，請使用 GUI 的重新檢查功能，或 `tools\runner\run-engagement.ps1 ... -RematchOnly`。

### 選用：檢視電腦內部（認證式檢查，Tier 2 以上）

外部掃描只能根據版本橫幅進行猜測。使用您提供的帳戶，Axoltek 可以登入並**讀取**已安裝的軟體、更新和安全性設定。它不會變更任何東西，而且每一道指令都會列在證據記錄中。在 GUI 中，請依照認證式檢查的步驟操作（許可、帳戶、伺服器身分、選用的 sudo、檢閱）。您需要：

1. **書面許可**，記錄為委託的授權紀錄（由誰授權、已簽署文件的參考編號和 SHA-256、有效日期、涵蓋哪些電腦）。範本：
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md)。
   沒有有效的紀錄，就不會連線到任何電腦。
2. **Windows 電腦：** 必須開啟 WinRM，最好透過 **HTTPS**，或以名稱搭配 **Kerberos** 連線，並且要有一個**專用的掃描帳戶**，只在這些電腦上擁有本機系統管理員權限（不是 Domain Admin）。Axoltek 絕不會變更 TrustedHosts 或 WinRM 設定。
3. **Linux 伺服器：** 這台電腦上需要有 **OpenSSH 用戶端**（Windows：*設定 > 系統 > 選用功能 > OpenSSH 用戶端*），以及一把**金鑰**（您的 SSH 代理程式、一個金鑰檔，或由 GUI 為您建立的掃描金鑰）。不使用密碼。請核准每台伺服器的身分指紋一次；如果之後指紋有變更，該伺服器會被封鎖，直到您刻意取代它為止。
   **sudo 預設為關閉**；如果您開啟它，只會使用五道固定的唯讀指令。

密碼和金鑰絕不會被儲存。詳細資訊：完整指南中的 [Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence) 一節。

## 5. 深入檢查（技能）

請 Claude 載入相關的技能，以進行更深入、需要判斷的工作 — 例如 *「use the security playbook to review our Active Directory」*（使用資安手冊審查我們的 Active Directory） — 涵蓋身分識別、雲端、應用程式安全、WiFi、偵測等。任何具侵入性的動作（漏洞利用、認證資訊測試、WiFi 射頻）都會暫停，等待您的核准（Tier 2）。

## 6. 記錄發現事項

將 `engagement\findings\_TEMPLATE.md` 複製成每個發現事項各一個新檔案（例如 `F-0001-...md`），然後填寫內容。用 `risk-scoring` 技能為每一項評分。

## 進階：7. 建立報告 <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
這會產生 `engagement\report\posture-report.md`，其中已填入嚴重程度統計和排序後的風險登錄表。加上 `-Variant board,itadmin`（或 `regulator`、`insurer`、`all`），即可從相同的資料建立給不同讀者的版本（`report\variant-*.html`）。請使用 `posture-report-generator` 和 `maturity-benchmark` 技能，完成敘述性章節（高階主管摘要、攻擊路徑、成熟度基準、發展藍圖）。

**已確認還是潛在？** 每個弱點發現事項都帶有一個標記。*已確認（認證式）* 表示 Axoltek 讀取了已安裝的軟體，而且廠商資料顯示缺少某項修正。*潛在（版本橫幅）* 只是從外部做出的猜測。當認證式檢查證明修正已經安裝時，這個潛在的發現事項會移到 **「已由認證式檢查排除」** 附錄，而不是直接消失。

**框架與稽核證據包。** 在 GUI 中，或在 `scope.json` 的 `reporting.frameworks` 中選擇框架（例如 ISO 27001、SOC 2、PCI DSS、紐西蘭 Privacy Act）。報告接著會顯示每個框架的差距檢視，您也可以為稽核人員建立一個 zip 檔：

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
這是對應性的證據，**不是**認證、稽核意見或適用性聲明書（Statement of Applicability）。

組織設定檔（`data/org-profiles.json`：home、small-office、smb、msp、enterprise、regulated）會建議掃描深度和報告版本；請在 GUI 中選擇一個，或執行 `python -m axoltek.profiles recommend --help`。（請先設定 `$env:PYTHONPATH='tools'`（PowerShell）或 `PYTHONPATH=tools`（bash），再從儲存庫根目錄執行這些 Python 模組。）**ai-adversary-defense** 外掛程式會加入 AI 攻擊者準備度檢查、一份管理員資料包（`docs\templates\ADMIN-PACK.md`），以及針對您自己的 AI 工具的強化措施。

## 進階：8. 基準評比與完成 <!-- advanced -->

使用 `maturity-benchmark`，依照 NZISM / NZ PSR / CIS v8 / Essential Eight / NIST CSF 為各領域評分，並誠實說明哪些有測試、哪些沒有測試。請依照報告的機密等級妥善保管；如果揭露等級高於 `masked`，它就屬於敏感資料 — 請限制存取權限，而且絕對不要提交它。

### 選用：手機上的警示

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
除非您選擇使用區域網路位址，否則警示服務只會留在這台電腦上。圍堵動作一律需要**兩位不同的人**透過各自手機上的連結核准，而且在 `alerting.json` 設定 `execution.live: true` 之前，都只是試執行。唯一的自動動作是**需要選擇加入**的誘餌回應：當已登錄的誘餌被使用時，該誘餌會被停用，而外部來源 IP 會被封鎖 1 小時。真實的帳戶、主機和內部位址絕不會被自動處理。詳細資訊請參閱完整指南中的 [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals)。

### 選用：應變會商室（發現異常時一起決定）

在應用程式中開啟 **防禦主控台** 分頁：

1. **警報檢查**：保持九項檢查開啟，匯入記錄檔後按 **立即檢查**。出現發現事項時，會在
   **應變室** 卡片中開啟一個事件。
2. **應變室**：選擇事件，閱讀卡片（正在發生什麼、日常比喻、核准後會做什麼、風險），並輸入您的全名。要請
   第二位核准人加入，請在 **將應變室連結傳送到手機** 中選擇此人；連結只會送到此人自己的提醒管道，且只能在此人
   已登錄的手機上使用。
3. 每個人在自己的裝置上按 **同意** 或 **拒絕**。在兩位不同的人於兩台不同的裝置上核准之前，
   不會執行任何動作。
4. **Axoltek 自身安全檢查**：按 **重新檢查**，並處理所有標示為有問題或需要查看的項目。
5. **AI 助手**（選用）：如果已安裝本機模型，請勾選 **在應變室中使用 AI 助手**。它負責解說和回答問題，從不核准
   或執行任何動作。

淺顯易懂的指南請見 [`docs/user/en/user-guide.md`](user-guide.md)（「應變室」）。

### 選用：Axoltek 手持裝置

LAN Tripwire、New-Device Watch、網路診斷、WireGuard、旅行用路由器、離線語音、Sub-GHz 頻譜、紅外線遙控器和 USB 模式，都在裝置教學中以 10 種語言逐步說明：[`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md)。任何會變更裝置狀態的操作，都只能透過 USB 傳輸線進行。裝置及其韌體屬於專有軟硬體，不包含在這個儲存庫中；該韌體未公開發布，也不受 Apache License 2.0 涵蓋。

每張 GUI 卡片都有一個 **?** 按鈕，提供淺顯易懂的說明，而且 GUI 的標籤、說明和訊息都已翻譯成全部 10 種支援的語言。有些文字仍會以英文顯示：工具名稱及其輸出、AI 對話提示、指南螢幕截圖，以及本機模型無法翻譯之語言的報告內文。

---

### 整體流程一覽

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

請參閱 [`examples/sample-engagement/`](../../../examples/sample-engagement/)，這是一個已完成的（虛構）範例，展示最終狀態的樣子。它是唯讀的：GUI 只會開啟它的報告，而它的示意紀錄只有在明確指定 `-DemoMode` 時才會被工具接受。絕對不要讓真實的執行指向 `examples/`。

## 9. 結案

報告交付後，請依照 [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md) 中的結案程序：將委託資料夾打包並計算雜湊值、移交、銷毀工作副本（先銷毀認證資訊），並保留一份簡短的銷毀紀錄。

<!-- translation: lang=zh-Hant source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 認證式主機收集

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

從外部掃描只能從服務橫幅猜測版本。登入主機則能讀到實際安裝了什麼、有哪些修補程式，以及它是如何設定的。這能把「潛在」的發現事項變成已確認的發現事項、排除誤判，也讓強化檢查得以進行。這同時也是 Axoltek 所做最敏感的事情，因此每一步都受到關卡管制、唯讀，並且留有紀錄。

**前提條件：**已通過範圍確認，主機已列在 `engagement/scope.json` 中，執行層級為**Tier 2**，有一份書面授權紀錄涵蓋每一台主機，且您在 `safety-ruleset` 的約束下作業。目標上的任何東西都絕不會被變更：每一個指令都是唯讀的，並列在證據記錄中。

## 對話時的黃金守則

- **絕不在對話中索取密碼、私密金鑰或密碼片語**，也絕不把它們放在命令列、檔案或發現事項中。使用者只會在圖形介面精靈中輸入 Windows 登入資訊。這些資訊只用於一次執行，絕不儲存。
- **Linux 只使用金鑰。**使用 SSH 代理程式（建議）或金鑰檔案。Linux 依設計沒有密碼選項。
- **告訴使用者將會讀取什麼。**精靈會列出每一項探測和指令。清單以外的任何東西都不會執行。
- **以淺白的方式說明拒絕原因。**如果關卡拒絕執行（沒有授權紀錄、時段已過期、主機不在涵蓋範圍內、登入方式錯誤、伺服器身分不受信任、STOP 旗標），代表沒有接觸任何東西。請協助修正原因；不要尋找繞過它的方法。

## 規劃收集

1. **先取得書面許可。**填寫授權紀錄：由誰給予許可（擁有者或受委派者，若為委派需附委派參考資料）、簽署文件的參考資料、日期和 SHA-256 指紋、開始和結束日期、涵蓋的 Windows 和 Linux 主機範圍、掃描帳戶名稱（絕不包含其密碼），以及登入方式。由他人營運的系統（IT 服務商、雲端公司、員工自己的裝置）也需要該方的同意。
2. **使用專用的最小權限帳戶。**每個平台使用一個唯讀的掃描帳戶，而不是個人帳戶或網域管理員帳戶。
3. **Windows（WinRM）。**選擇加密的 HTTPS（建議）、Kerberos 或 Negotiate。Axoltek 絕不使用 Basic、未加密的 WinRM、CredSSP，也不會變更 TrustedHosts。每台主機會執行三項唯讀探測：修補程度、已安裝的軟體（解除安裝登錄機碼、hotfix ID）以及安全設定（防毒、磁碟加密、防火牆、遠端桌面、PowerShell 記錄、本機管理員）。密碼透過標準輸入傳給本機的 PowerShell 處理程序，絕不放在其命令列上。
4. **Linux/Unix（SSH）。**Axoltek 使用系統的 OpenSSH 用戶端，且只使用一把金鑰：您選擇的代理程式金鑰，或一個金鑰檔案。精靈可以建立掃描用金鑰，並提供 `authorized_keys` 行（限定只能從這台電腦使用）給伺服器管理員。只會執行允許清單中的唯讀指令。
5. **核准每台伺服器的身分。**在任何 Linux 登入之前，請檢查伺服器，並把每個身分指紋與管理員在伺服器上看到的內容比對。只會連線到受信任的伺服器。身分已變更的伺服器會立即停止，且除非明確更換，否則無法再次被信任。
6. **系統管理員檢查是選用的。**有些 Linux 設定（實際生效的 SSH 設定、防火牆規則、稽核規則）需要 sudo。只有在範圍允許 sudo **而且**本次執行開啟了它時才會執行，而且只會透過 `sudo -n` 執行列出的唯讀指令。不開啟也很安全：這些設定會顯示為「未評估」。

## 解讀結果

- **每台主機：**每台電腦都會顯示它是如何連線的（WinRM、SSH、SSH+sudo）以及結果：`ok`、`auth_failed`、`hostkey_mismatch`、`timeout`、`error` 或 `not_attempted`，並附上一則淺白的「接下來該怎麼做」提示。
- **資料的用途：**`vulnerability-content-and-correlation` 會把軟體清冊與廠商資料比對；`patch-and-eol-review` 會使用修補程度和停止支援資訊；強化規則會評估收集到的設定。收集器本身不會寫入任何發現事項。
- **缺少的資料不代表通過。**無法讀取的設定是「未評估」，絕不是「合規」。請如實回報涵蓋範圍，包括登入失敗的主機。

## 記錄發現事項

發現事項來自比對程式，並符合 `risk-scoring` 的結構：`f-vuln-cred-*`（缺少的修正）、`f-eol-*`（停止支援）、`f-patch-remote-*`（Windows 修補程式的新舊程度和等待中的更新）以及 `f-harden-*`（每一條未通過的強化規則一項），每一項的信心程度為 `confidence: confirmed (credentialed)` 或 `likely (credentialed version)`。框架參考包括 CIS Control 4「安全設定」和 Control 7「持續弱點管理」、Essential Eight 修補、NZISM，以及為報告選擇的框架。以 `risk-scoring` 評分；透過 `engagement-orchestrator` 排定順序。

## 防護原則

- 僅限 Tier 2。在接觸每台主機、執行每個指令之前，都會再次檢查層級、授權紀錄、範圍成員資格、測試時段、保存期限、排除項目、STOP 旗標，以及（SSH 的）受信任伺服器身分。任何一項失敗都會在連線之前停止。
- 永遠唯讀。不在任何目標上安裝、不變更服務、不重新開機、不寫入。
- 機密不進入紀錄：如果記錄的輸出中出現機密，該證據檔案會被替換為 `[redacted: secret detected]`。
- 範圍外和永不接觸的系統保持不動。在 `activity-log.md` 中記錄本次執行。

## 使用 Axoltek 執行

**圖形介面路徑。**開啟圖形介面（Windows 上是 `easy-gui.bat`，Linux/macOS 上是 `./easy-gui.sh`）。

1. 在 **02 · 執行層級與治理**（標籤鍵 `gui.card_tier`，說明 ID `tier`）中選擇 Tier 2。
2. 開啟**檢視電腦內部（認證式檢查）**（`wiz.cw_title`，說明 ID `cred.wizard`），並依照其五個步驟進行：
   - **步驟 1/5：許可**（`wiz.cw_s1_title`，說明 ID `cred.permission`）：勾選允許的電腦類型，然後填寫**書面許可（授權紀錄）**（`wiz.cw_auth_legend`，說明 ID `cred.authrecord`），並按**儲存許可紀錄**（`wiz.cw_auth_save`）。
   - **步驟 2/5：登入資訊**（`wiz.cw_s2_title`）：**Windows 電腦**（`wiz.cw_2a_title`，說明 ID `cred.windows_depth`；網域的說明 ID `cloud.domain`）和 **Linux / Unix 伺服器**（`wiz.cw_2b_title`，說明 ID `cred.linux`）。請先使用**在一台電腦上測試**（`wiz.cw_test_btn`）。為了安全起見，測試後 Windows 密碼欄位會被清空。
   - **步驟 3/5：確認伺服器的身分**（`wiz.cw_s3_title`，說明 ID `cred.hostkeys`）：按**檢查伺服器**（`wiz.cw_ks_btn`），比對指紋，然後按**儲存受信任的伺服器**（`wiz.cw_pins_save`）。
   - **步驟 4/5：系統管理員檢查（選用）**（`wiz.cw_s4_title`，說明 ID `cred.sudo`）。
   - **步驟 5/5：檢閱並執行**（`wiz.cw_s5_title`，說明 ID `cred.review`）：檢查弱點資料（說明 ID `vulndata`），然後按**執行安全評估**（`gui.btn_run`，說明 ID `run.controls`）。
3. 閱讀**認證式檢查結果**（`wiz.cw_res_title`，說明 ID `cred.results`）。

**CLI。**建議使用圖形介面。命令列執行方式是 `./tools/easy-run.ps1 -Tier 2`。它只會在實際執行的 Tier 2 或 Tier 3 執行中啟動收集器，而且只有在 `docs/CONFIGURATION.md` 中所述的單次執行登入變數已設定時才會啟動。這些變數由使用者在自己的終端機中設定；絕不替使用者設定、讀取或顯示它們。Linux 需要 `AXOLTEK_SSH_USER` 加上 `AXOLTEK_SSH_KEY`（金鑰檔案路徑），或 `AXOLTEK_SSH_AGENT=1` 搭配 `AXOLTEK_SSH_AGENT_PUB`；Linux 沒有密碼變數。單一步驟從 `tools` 資料夾執行：

| 工作 | 指令 |
|---|---|
| 只收集 Linux | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| 只收集 Windows（登入資訊由圖形介面的執行路徑設定） | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| 對收集到的設定評估強化規則（離線） | `python -m axoltek.patch.hardening_rules ../engagement` |
| 只檢查強化規則檔案 | `python -m axoltek.patch.hardening_rules --validate-only` |

**輸出存放位置（委託資料夾）。**

- `assets/software-inventory.json` 和 `assets/host-config.json`（WinRM 和 SSH 的結果依 IP 位址合併），以及 `assets/remote-patch-results.json`（Windows）。
- `credentialed/ssh-host-keys.json`（受信任的伺服器身分），快照在 `evidence/credentialed/pins/`。
- `evidence/credentialed/<run_id>/commands.jsonl`：每台主機執行過的每一個指令。
- `evidence/check-results.jsonl`：通過之檢查的正面證據。
- `scope.json`：授權紀錄，以及允許的平台。

**層級。**任何登入都屬於 Tier 2。離線的強化評估屬於 Tier 1。

**如何驗證。**在**認證式檢查結果**中，每台範圍內的主機都應顯示 `ok` 或原因。開啟 `evidence/credentialed/<run_id>/commands.jsonl`，確認只執行了列出的唯讀指令。檢查委託中沒有任何檔案包含密碼。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 執行層級 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 檢視電腦內部（認證式檢查） |
| `help.cred.wizard.title` | Look inside your computers | 檢視電腦內部 |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | 步驟 1/5：許可 |
| `help.cred.permission.title` | Permission | 許可 |
| `wiz.cw_auth_legend` | Written permission (authorization record) | 書面許可（授權紀錄） |
| `help.cred.authrecord.title` | Written permission record | 書面許可紀錄 |
| `wiz.cw_auth_save` | Save the permission record | 儲存許可紀錄 |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | 步驟 2/5：登入資訊 |
| `wiz.cw_2a_title` | Windows computers | Windows 電腦 |
| `help.cred.windows_depth.title` | Windows sign-in | Windows 登入 |
| `help.cloud.domain.title` | Windows domain login | Windows 網域登入 |
| `wiz.cw_2b_title` | Linux / Unix servers | Linux / Unix 伺服器 |
| `help.cred.linux.title` | Linux sign-in | Linux 登入 |
| `wiz.cw_test_btn` | Test on one computer | 在一台電腦上測試 |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | 步驟 3/5：確認伺服器的身分 |
| `help.cred.hostkeys.title` | Server identity | 伺服器身分 |
| `wiz.cw_ks_btn` | Check servers | 檢查伺服器 |
| `wiz.cw_pins_save` | Save trusted servers | 儲存受信任的伺服器 |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | 步驟 4/5：系統管理員檢查（選用） |
| `help.cred.sudo.title` | Administrator checks (sudo) | 系統管理員檢查（sudo） |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | 步驟 5/5：檢閱並執行 |
| `help.cred.review.title` | Review before you run | 執行前檢閱 |
| `help.vulndata.title` | Vulnerability data | 弱點資料 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 執行、緊急停止與重新開始 |
| `wiz.cw_res_title` | Credentialed results | 認證式檢查結果 |
| `help.cred.results.title` | Credentialed results | 認證式檢查結果 |
<!-- labels:end -->

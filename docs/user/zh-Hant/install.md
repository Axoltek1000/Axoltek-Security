<!-- translation: lang=zh-Hant source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# 安裝

需要「安裝」的東西有兩樣：**資安手冊技能**（安裝到 Claude Code 中）和**評估工具**（安裝到操作人員的電腦上）。兩者可以單獨使用，但搭配在一起才是完整的體驗。

## 一般使用：安裝程式和應用程式

使用安裝程式安裝 Axoltek，或在 Axoltek 資料夾中按兩下 `easy-gui.bat`（Windows）或啟動 `./easy-gui.sh`（macOS、Linux）。在應用程式中，**安全性工具** 卡片可透過 **安裝** 安裝掃描工具，並在每個工具的 **i** 按鈕下顯示步驟；憑證檢查精靈的第 5 步會下載弱點資料。下文標有「進階」的章節用於透過主控台進行安裝和檢查。

應變會商室、九項預警檢查和 Axoltek 的自我安全檢查不需要額外安裝：它們是應用程式的一部分
（**防禦主控台** 分頁）。選用的 **AI 助手** 需要本機模型伺服器（Ollama）和一個模型；應用程式中的
**AI 助手** 卡片會顯示適合這台電腦和您的 AI 政策的模型大小，並在您確認後安裝。沒有模型時，一切仍可使用
內建的淺顯文字正常運作。手機或平板透過同一區域網路、經由提醒服務加入應變會商室（見完整指南中的 [提醒服務和手機
核准](../../GUIDE.md#alert-service-and-phone-approvals)）；手機上不需要安裝應用程式。

## 進階：事前準備 <!-- advanced -->

- **Claude Code**（CLI、桌面版或 IDE），用來使用這些技能。
- **Windows PowerShell 5.1+**（建議 7+）— 這些指令碼主要使用的 shell。Linux/macOS 操作人員可以使用 `.sh` 對應版本（需要 `jq`）。如果 Windows 顯示「running scripts is disabled on this system」（此系統已停用指令碼執行），請執行一次 `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`（或以 `powershell -ExecutionPolicy Bypass -File <script>` 啟動指令碼）；如果儲存庫來自下載的 ZIP，也請對這些指令碼執行 `Unblock-File`。
- **Python 3.11+**（已在 3.11、3.12 和 3.13 上測試），供網頁 GUI（`easy-gui`）和報告引擎使用。GUI 啟動器在 Python 3.8+ 上即可啟動，但報告引擎未在 3.11 以下版本測試。在 Windows 上，請從 python.org 安裝，或執行 `winget install Python.Python.3.12`；Microsoft Store 的 `python` 別名替代程式並不足夠。
- 用來自動安裝工具的**套件管理員**：winget（Win11）、scoop 或 chocolatey；部分工具需要 pip/git。
- 報告引擎和 GUI 信任／情資面板所需的 **Python 套件**（jinja2、jsonschema、cryptography；以雜湊值鎖定）。請安裝一次，最好安裝在虛擬環境中：

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  當虛擬環境已啟用時，啟動器（`easy-gui`、`check-prereqs`）會使用該虛擬環境的 Python，因此 GUI 會在您安裝套件的那個直譯器上執行。
- 執行 `tools\check-prereqs.ps1`，查看哪些已經具備、哪些還缺少（它也會回報上述 Python 套件能否匯入）。

### 選用：認證式檢查（讀取電腦內部）

只有在您希望 Axoltek 登入電腦，並讀取已安裝的軟體、更新和設定時才需要（Tier 2 以上，並需要書面授權紀錄）。被檢查的電腦上不需要額外安裝任何東西。

- **Windows 電腦（WinRM）：** 被檢查的電腦上必須開啟 WinRM，最好使用 **HTTPS 接聽程式**（連接埠 5986），或在網域內可**以名稱搭配 Kerberos** 連線。建立一個**專用的掃描帳戶**，只在範圍內的電腦上擁有本機系統管理員權限（例如在該 OU 上使用「受限制的群組」原則），**不要使用 Domain Admin**；限制它可以登入的位置，並在不掃描時停用它。Axoltek 絕不會變更 TrustedHosts、WinRM 設定、防火牆或服務，也絕不會使用 CredSSP、Basic 或未加密的連線。在執行 Axoltek 的電腦上，會使用 Windows PowerShell 5.1 或 PowerShell 7 進行連線。
- **Linux / Unix 伺服器（SSH）：** 執行 Axoltek 的電腦上需要有 **OpenSSH 用戶端 8.0 或更新版本**（Windows 10/11：*設定 > 系統 > 選用功能 > OpenSSH 用戶端*；Linux：`openssh-client` 套件；macOS 已內建）。Axoltek 只使用這個系統用戶端，不需要額外的 Python 套件。登入**只使用金鑰**（您的 SSH 代理程式、一個金鑰檔，或 GUI 可以在 `~/.ssh/axoltek_scan_ed25519` 建立的掃描金鑰）；請把對應的公開金鑰交給伺服器管理員。**sudo 是選用的，預設為關閉**；如果使用，管理員只需允許 GUI 列出的五道唯讀指令。

逐步說明請參閱 GUI 和 [`docs/user/`](../README.md)；技術規格請參閱 [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md)。

### 選用：弱點資料

廠商弱點資料（Microsoft MSRC、適用於 Linux 發行版的 OSV.dev、endoflife.date）**並未隨附**於 Axoltek。請在需要時，透過 GUI 的弱點資料按鈕下載，或使用：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

資料會儲存在 `data/intel-cache/msrc/`、`data/intel-cache/osv/` 和 `data/intel-cache/eol/`（已被 git 忽略，絕不會包含在匯出檔或安裝程式中），而且只會透過 HTTPS 從 `api.msrc.microsoft.com`、`osv-vulnerabilities.storage.googleapis.com` 和 `endoflife.date` 下載。如果您的網路使用允許清單，請允許這些主機。下載完成後，比對作業會離線執行。

### 平台支援

| 功能 | Windows | Linux | macOS |
|---|---|---|---|
| GUI 和報告引擎 | 是 | 是 | 是 |
| 評估執行器（`easy-run`） | 是（建議使用 PowerShell 7） | 是（需要 `pwsh`） | 是（需要 `pwsh`） |
| 透過 USB 序列埠連接裝置 | 是（已內建） | 需要選用的 `pyserial` 套件（`pip install pyserial`）；沒有它時，橋接程式會改用裝置的 Wi-Fi 配對熱點，並顯示警告 | 與 Linux 相同 |
| 已儲存機密資料的靜態保護 | Windows DPAPI（每位使用者） | 以密碼片語為基礎 | 以密碼片語為基礎 |
| 原生安裝程式 | `.exe`（Inno Setup） | `.deb` | `.pkg` |

會改變行為的環境變數列在 [docs/CONFIGURATION.md](../../CONFIGURATION.md) 中；一般使用時都不需要設定。

## 1. 安裝資安手冊（技能）

將這個儲存庫新增為 Claude Code 外掛程式市集，然後先安裝 router，再安裝您需要的外掛程式：

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

請先安裝 `security-router` — 它會把每項工作導向正確的技能，並強制執行授權關卡。其餘的依需要加入（只做身分識別的委託？只需要 router + orchestrator + identity-assessment + reporting）。

## 進階：2. 安裝評估工具 <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

只有免費/開放原始碼的工具會自動安裝。商業／免費軟體工具（Nessus、Burp Pro、PingCastle、Purple Knight）會列出並附上說明 — 請依照正確的授權條款自行取得。*（Linux/macOS：`tools/install.sh`。）*

安裝程式如何選擇安裝方式（GUI 的 **安裝** 按鈕使用相同的規則）：

- Windows 的順序：winget（固定 `--version`）、GitHub 官方發行版本（`release` 項目：下載到一個私人暫存資料夾，在開啟壓縮檔**之前**並透過同一個已鎖定的檔案控制代碼檢查固定的 SHA-256，只把指定的二進位檔解壓縮到 `~/.axoltek-tools/bin`，不會執行任何東西）、發行者的官方安裝程式（`installer` 項目）、Scoop、Chocolatey（僅限從系統管理員工作階段執行）、pipx、pip、PowerShell Gallery、Go（固定 `@vX.Y.Z`）、git。
- **Windows 上的 Nmap** 使用來自 nmap.org 的官方 `nmap-7.993-setup.exe`（winget 只有 2019 年的 Nmap 7.80）。安裝程式會檢查 nmap.org 摘要檔中公布的 SHA-256，**以及** Authenticode 簽章（*Nmap Software LLC*），然後開啟 Nmap 自己的安裝程式視窗。該視窗需要您點按並**核准系統管理員權限（UAC）**；請保持勾選 **Npcap**。取消權限提示或安裝程式時，會回報為*已取消*。
- **Windows 上的 ZAP** 透過 winget 安裝（ZAP 2.17.0），它會要求系統管理員核准，並一併安裝它需要的 Java 17 執行環境；GUI 會在開始之前先告知您。如果沒有系統管理員權限，請改用 Scoop 的 Extras bucket（`scoop bucket add extras; scoop install extras/zaproxy`；需要 Java 17 或更新版本）。Axoltek 絕不會替您新增 Scoop bucket：在您自行新增 `extras` 之前，計畫會顯示 *Needs Scoop extras bucket*（需要 Scoop extras bucket），並顯示該指令。
- 有些 Python 工具還不支援最新的 Python：`tools.json` 會指定 pipx 為它們使用的 Python 版本（`pipx install --python 3.13 prowler==5.53.0`），因此請在安裝這些工具之前，先安裝該 Python 版本（python.org）。
- `~/.axoltek-tools/bin` 會被加到 GUI、`easy-run.ps1`、`run-engagement.ps1` 和 `check-prereqs.ps1` 的 PATH 結尾。若要在您自己的終端機中使用這些工具，請自行加入，例如在 PowerShell 中：
  `$env:PATH += ";$HOME\.axoltek-tools\bin"`（或在 Windows 設定中把它加入您的使用者 PATH）。
- Linux/macOS：只有在已經是 root 時才使用 apt / snap（絕不會跳出 sudo 提示；否則會顯示確切的 `sudo apt install ...` 指令）、Homebrew、pipx、pip、Go、git。
- 工具可以在 `tools.json` 中使用 `"prefer"`，針對某個作業系統把特定的管理員移到該順序的最前面（只有該作業系統順序中的名稱才有效；其他的都會被忽略）。**Linux 上的 Nikto 和 testssl.sh** 使用 `"prefer": ["git"]`：**安裝** 按鈕會把固定的上游標籤（Nikto 2.6.1、testssl.sh 3.2.5）複製到 `~/.axoltek-tools/<tool>`，檢查複製結果是否正好是固定的 commit（`git_commit`；否則會刪除複製的內容，因此被移動的標籤或同名的分支都無法安裝其他程式碼），並在 `~/.axoltek-tools/bin` 中寫入一個小型啟動器（`nikto`、`testssl.sh`）。兩者都會經過身分檢查，因此 GUI 和掃描執行器都會優先查看該資料夾。只有在無法使用 git 時，才會使用發行版的套件（例如 Debian 的 Nikto 2.1.5）。安裝期間不會執行任何來自複製內容的東西。git 版本需要它們的執行元件：Nikto 需要附帶 `XML::Writer` 的 Perl（Debian / Ubuntu：`libxml-writer-perl`），testssl.sh 需要 bash、OpenSSL 和 `hexdump`（`bsdextrautils`）；缺少其中之一時，安裝程式會發出警告，工具面板接著會顯示該工具「尚無法啟動」，而不會誤報成其他程式。當複製內容屬於一般使用者時，啟動器會拒絕以 root 身分執行。Nikto 啟動器會固定 Nikto 的程式資料夾，因此 Nikto 絕不會從啟動時所在的資料夾載入外掛程式。macOS 則維持使用 Homebrew。
- **Linux 上的 Lynis 只從發行版的套件安裝**（`apt`），絕不從 git 安裝：Lynis 的稽核是以 root 身分執行，而屬於您使用者的複製內容或啟動器，可能被任何以您身分執行的程序替換。GUI 絕不會以 root 身分執行，因此它會顯示 *Needs apt*（需要 apt）以及確切的指令 `sudo apt-get install -y lynis`（`install.sh --tool lynis --allow-sudo` 會替您執行）。若要使用較新的上游發行版本（Lynis 3.1.7），**i** 指南提供了選用的手動步驟：以 root 身分將 `git clone --depth 1 --branch 3.1.7` 複製到一個新的 `/opt/lynis`（只有 root 能變更的資料夾；如果複製失敗或資料夾已經存在，請停止），檢查只有 root 擁有並能變更它（`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print` 必須沒有任何輸出），檢查 `git -C /opt/lynis rev-parse HEAD` 輸出的是 `2e99f92265760b73fd6b139868eb8d4116624030`，然後以 root 身分從該資料夾執行 `./lynis audit system`。Lynis 不會寫入任何啟動器。GUI 會偵測發行版的套件（也包括 `/usr/sbin` 中的套件，Debian 不會把它放在一般使用者的 `PATH` 中）。
- **一鍵下載 GitHub 官方發行檔案僅限 Windows**（Nuclei、Subfinder、httpx、naabu、TruffleHog、Amass，以及 Linux 上的 Gitleaks）。在 macOS 和 Linux 上，如果電腦上有 Homebrew、apt、snap、pipx 或 Go，**安裝** 就會使用它們，而「安全工具」卡片也會在頂端註明這一點。對這些工具，**i** 按鈕也會顯示適用於您處理器（amd64 或 arm64）的確切官方檔案，以及簡短的操作說明：用 `curl` 下載壓縮檔和發行者的總和檢查碼檔案，用 `sha256sum -c`（Linux）或 `shasum -a 256 -c`（macOS）同時對照固定的 SHA-256 和發行者的總和檢查碼檔案進行檢查（兩者都必須輸出 `OK`），只解壓縮二進位檔，然後複製到 `~/.local/bin`。請確認 `~/.local/bin` 位於您的 `PATH` 中。
- 缺少的套件管理員**絕不會替您安裝**：該工具會被回報為 *Needs Go / Scoop*（需要 Go / Scoop），而 GUI 的 **i** 按鈕會顯示手動步驟。
- 一次安裝一個工具：`tools\install.ps1 -Tool nuclei`（或 `tools/install.sh --tool nuclei`）會輸出 `AXOLTEK_RESULT {...}`，並以下列代碼結束：0 已安裝、1 失敗、2 沒有安裝任何東西、3 被供應鏈規則拒絕。

每個工具和作業系統的手動步驟都在 `tools/tool-install-guides.json` 中，安裝方式則在 `tools/tools.json` 中。請只從官方發行者或所顯示的確切套件 ID 安裝，驗證總和檢查碼或簽章，執行指令碼之前先閱讀內容，絕不要把下載的內容直接導入 shell 執行，而且除非廠商要求，否則避免使用系統管理員權限。

來自開放套件庫（pip、pipx、PowerShell Gallery）的套件，只有在 `tools.json` 固定其版本時才會安裝。每個隨附的 winget、pip/pipx、PowerShell Gallery、Go、git、release 和 installer 項目都已固定版本（所有版本都已在 2026-11-27 對照官方發行版本檢查過），因此任何安裝都不會額外要求確認。apt、snap、brew、Chocolatey 和 Scoop 會安裝其管道所提供的版本。在 Linux 上，Nikto 和 testssl.sh 會先從其固定的 git 標籤安裝，因為 apt 套件比較舊；只有在無法使用 git 時才會改用 apt，(i) 說明中也會註明這一點。Linux 上的 Lynis 只使用發行版的套件（它的稽核以 root 身分執行）；它固定的 git 標籤是一個手動的 (i) 選項。Gophish 沒有官方的總和檢查碼檔案，因此絕不會以一鍵方式安裝。您自行加入但未固定版本的項目會被拒絕，除非您傳入 `-AllowUnpinned`（`install.ps1`）或 `--allow-unpinned`（`install.sh`，在 `--category` 模式中也適用）；GUI 則會改為請您確認。這個參數會接受套件庫中最新的發行版本。

固定的版本是經過審查的基準。若要改用較新的發行版本，請查看發行者的版本說明，從發行者的總和檢查碼檔案（或 GitHub API 的資產摘要）取得新的 SHA-256，然後審慎地更新 `tools/tools.json`；`tools/axoltek/tests/test_tool_pins_and_platforms.py` 中的測試會檢查每個項目都維持固定版本。

這些工具是依其各自授權條款提供的第三方軟體（請參閱 `tools/tools.json` 中的 `license` 欄位，以及 `THIRD-PARTY-NOTICES.md` 第 4 節）。Axoltek 不散布這些工具；您需要從其發行者安裝，並遵守它們的授權條款。

建議使用**專用的評估工作站** — 在受管理的公司裝置上安裝資安工具可能需要核准，而且可能觸發 EDR。

**請將委託資料存放在同步資料夾之外。** 建議使用本機、不同步、已加密的複製（例如 `C:\work\security-playbook`）。如果複製位於 OneDrive（包括 Windows 將「文件」或「桌面」透過「已知資料夾移動」移入的情況）、Dropbox、iCloud Drive 或 Google Drive 中，GUI 會改把委託存放在一個私人的個人使用者資料夾中（Windows 上為 `%LOCALAPPDATA%\Axoltek\engagements`），並封鎖任何委託資料夾有同步的執行，同時提供一鍵修正：**使用本機資料夾（建議）**。請參閱 [docs/DATA-HANDLING.md](../../DATA-HANDLING.md)。

## 進階：3. 驗證 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

然後依照 [QUICKSTART.md](quickstart.md) 執行您的第一次評估。以淺顯文字撰寫的使用者指南在 [`docs/user/`](../README.md) 中。

### 驗證下載的安裝程式

> **適用於日後的二進位發行版本。** 第一個社群發行版本只提供原始碼：目前還沒有預先建置的安裝程式或 `SHA256SUMS-*` 檔案可以下載。如果您需要安裝程式，請用
> `tools/packaging/` 自行建置。

每個二進位發行版本都附有一個總和檢查碼檔案（`SHA256SUMS-windows.txt`、`SHA256SUMS-deb.txt`、`SHA256SUMS-pkg.txt`）。執行之前，請先檢查您下載的檔案：

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

如果安裝程式的總和檢查碼或簽章無法通過驗證，請不要執行它。

## 注意事項

- 這個儲存庫是公開的。任何存有真實委託資料的複製或分支（fork）都請保持私人（請參閱 [SECURITY.md](../../../SECURITY.md)）。
- `engagement/` 下的實際委託資料已被 git 忽略，絕對不可以提交。保存、結案和銷毀規則請參閱 [docs/DATA-HANDLING.md](../../DATA-HANDLING.md)。
- 維護人員若要驗證儲存庫本身（JSON + 技能結構），這些檢查只是簡單的 `python -c "import json"` / frontmatter grep — 請參閱 [完整指南](../../GUIDE.md#-repository-structure) 中的外掛程式結構。

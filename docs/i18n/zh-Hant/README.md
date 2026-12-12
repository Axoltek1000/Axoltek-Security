<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **翻譯說明。** 本頁為方便閱讀而以機器翻譯，尚未經母語人士審閱。以英文版 [`README.md`](../../../README.md) 為準。授權、CLA 與商標條款僅以英文版適用。發現錯誤嗎？歡迎提供修正，方法請見 [`TRANSLATING.md`](../TRANSLATING.md)。

<p align="center">
  <a href="../../../README.md">English</a> ·
  <a href="../es/README.md">Español</a> ·
  <a href="../fr/README.md">Français</a> ·
  <a href="../de/README.md">Deutsch</a> ·
  <a href="../it/README.md">Italiano</a> ·
  <a href="../pt/README.md">Português</a> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <a href="../zh-Hans/README.md">简体中文</a> ·
  <strong>繁體中文</strong>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="Axoltek 的六角恐龍徽章在一面防護盾牌的中央發光，透過電路線連接到伺服器、筆記型電腦、路由器、手機、平板電腦和智慧音箱，盾牌邊緣有紅色碎片正在碎裂" width="100%">
</p>

# Axoltek

<p align="center">發現問題。由人主導圍堵。能復原的就復原。</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek 是一個本機優先的安全平台，適用於你擁有或獲授權評估的網路、電腦與雲端帳戶。它會檢查你的安全態勢、監看已知的攻擊模式；一旦發現異常，在執行任何高影響操作之前，都會先取得兩個人的核准。它在你自己的電腦上執行，用淺白的語言說明自己，並把決定了什麼、做了什麼保存為可偵測竄改的紀錄。

<p align="center">本機優先 · 人在迴路 (HITL) · 雙人核准 · 10 種語言 · Apache-2.0</p>

> [!IMPORTANT]
> **專案狀態：預先發行的社群版。** Axoltek 尚未在正式環境或商業情境中使用過，也尚未經過獨立的安全稽核或滲透測試。請先在實驗室或其他非關鍵環境中試用，並與你現有的安全工具搭配使用，而不是取代它們。實際動作在你啟用之前一律維持試執行，是否核准某個動作由你決定。在依賴 Axoltek 之前，請閱讀 [`DISCLAIMER.md`](../../../DISCLAIMER.md)（英文），包括其中的[已知限制](../../../DISCLAIMER.md#known-limitations)。

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Axoltek 前導影片的動畫預覽。選取即可開啟 10 秒的影片。" width="720"></a>
  <br>
  <sub>10 秒預告影片（無聲音）</sub>
</p>

## 查看範例報告

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Axoltek 範例安全報告的開頭部分：關鍵數字（例如 81/100 的風險分數，以及高、中嚴重性發現的數量）和依嚴重性劃分發現的環形圖" width="720"></a>
</p>

這就是一份完成的 Axoltek 報告。它根據一個虛構的組織產生，因此其中所有名稱、位址和發現都是編造的。報告呈現給管理層的關鍵數字和圖表、對網際網路開放之服務的世界地圖、攻擊者可能如何把這些問題串連起來、修復路線圖，以及完整的技術細節。

- [開啟範例報告（HTML）](../../samples/axoltek-sample-posture-report.html)（英文）。GitHub 會把 HTML 檔案顯示為程式碼，請下載該檔案並用瀏覽器開啟。
- [下載範例報告 PDF](../../samples/axoltek-sample-posture-report.pdf)（約 2 MB，英文）。

---

## 為什麼選擇 Axoltek

六角恐龍能再生失去的部分。Axoltek 也建立在同樣的理念上：發現問題，只有在人核准後才圍堵，而且大多數變更都能復原；無法復原時，卡片會清楚說明。監看與文書工作交給軟體，決定由人來做。

如需深入了解每項功能、指令與安全規則，請閱讀[完整指南](../../GUIDE.md)（英文）、[`QUICKSTART.md`](../../../QUICKSTART.md)（英文）以及 [`docs/user/`](../../user/README.md) 中的使用者指南。

## 主要功能

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="九張插圖方塊，每張都有六角恐龍吉祥物：一顆發光的 AI 大腦位於一台小小的房屋造型電腦裡；兩隻手同時轉動兩把鑰匙；家用網路上的手機、智慧音箱和手錶受到圓頂保護；雷達掃描在網路地圖上找到一個紅點；一個威脅被封在玻璃立方體中；六角恐龍重新長出手臂；一串封存的玻璃方塊；一隻手伸向作為誘餌的寶箱；以及各種顏色的對話泡泡" width="100%">
</p>

| | | |
|---|---|---|
| **1. 適合你硬體的本機 AI。** 應用程式會讀取這台電腦的記憶體與圖形硬體，並在你的 AI 政策範圍內建議合適的開放模型大小。 | **2. 由人核准。** 高影響操作需要兩位不同的具名人員，各自在自己已註冊的裝置上核准。 | **3. 用手機或平板核准。** 每位核准者透過傳送到本人警示管道的一次性連結，註冊自己的手機或平板。實際操作還需要該手機驗證器應用程式中的驗證碼。手機使用瀏覽器、驗證器應用程式，以及 ntfy 等警示應用程式：不需要安裝任何 Axoltek 應用程式。 |
| **4. 即時偵測。** 九項警示檢查（D1-D9）會在匯入的日誌與收到的警示中尋找已知的攻擊模式。 | **5. 圍堵。** 由程式碼建立的計畫透過 Microsoft Entra ID、Microsoft Defender、AWS IAM、Active Directory、OPNsense 與主機防火牆等連接器執行。預設為演練模式。實際模式目前需要 Windows，因為連接器的機密保管庫在 Windows 上執行。 | **6. 復原與還原。** 可以復原的步驟都有各自的復原操作，無法復原的步驟會在卡片上清楚說明。每個封鎖都有結束時間。回復是一個需要兩個人核准的新計畫。 |
| **7. 可偵測竄改的紀錄。** 事件討論串、執行與稽核日誌以雜湊鏈結，並在這台電腦上封存。當某筆紀錄與其封存不再相符時，應變室會停止更新並發出提示。這能偵測到變更，但無法阻止擁有同一電腦帳戶的人進行變更。 | **8. 誘餌與絆線。** Axoltek 會建議在哪裡放置誘餌，能及早發現入侵者。由兩個人核准，由一個人放置。 | **9. 淺白語言，10 種語言。** 卡片附有淺白易懂的說明。應用程式、說明文字與報告框架提供 10 種語言。 |

## 應變室如何運作

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="四格畫面：六角恐龍在桌上螢幕的網路地圖中發現一個紅色警示；一個人權衡以盾牌、鎖和復原箭頭表示的三個選項；第二個人坐在沙發上用平板核准；兩人一起看著被封在六角形中的威脅，旁邊是一串封存的記錄方塊" width="100%">
</p>

1. **訊號。** 警示檢查在收到的日誌或警示中發現已知的攻擊模式。只有當兩個獨立來源一致時，才會提議圍堵；否則就繼續監看或提供建議。
2. **提議。** Axoltek 建立一個事件，並以淺白的語言顯示決策卡片：發生了什麼、核准後會做什麼、採取行動與等待各自的風險，以及能否復原。計畫由程式碼依固定對應表建立。選用的本機 AI 可以改寫卡片的措辭，但從不選擇操作。
3. **第二次核准。** 第一個人在自己的裝置上核准。在另一位不同的人員於另一台不同的裝置（例如本人已註冊的手機或平板）上核准之前，什麼都不會執行。
4. **執行與檢查。** 每個步驟在執行前後都會檢查。如果某個步驟失敗，它自己的復原操作會執行一次（僅在有復原操作且可以安全地自動執行時），然後卡片交回給人。所有內容都會寫入雜湊鏈紀錄。

## 擅長的事

- **態勢掃描與報告。** 在從網路、身分到雲端與 AI 服務的 12 個領域進行唯讀探查，更嚴格的層級需要人工核准。報告提供 HTML（深色或淺色）、列印為 PDF 與 Markdown 格式。
- **憑證檢查。** 使用你提供的帳戶與書面授權紀錄，讀取 Windows（WinRM）與 Linux（OpenSSH）電腦上已安裝的軟體、更新與設定，不做任何變更。
- **離線弱點比對。** 下載一次弱點資料（Microsoft、OSV.dev、endoflife.date），然後在你自己的電腦上比對，讓發現項目可以標示為「已確認」而不是「潛在」。
- **引導式修補。** 為每個發現項目提供修補指引、已簽章的指令目錄，以及執行前審閱的匯出。不會自動套用任何內容：執行修補始終走經人核准的路徑。
- **框架對應與證據包。** 將發現項目對應到 ISO/IEC 27001、SOC 2、PCI DSS、NIST CSF 2.0 與 CIS Controls v8 等框架，並以稽核證據包彙整證據。這能支援你的準備工作；它不是稽核。
- **可離線使用的資料。** 威脅目錄與已下載的弱點資料在沒有網際網路連線時也能繼續使用。
- **圖形介面優先。** 啟動後，日常使用不需要編輯檔案、設定環境變數或使用主控台。
- **隱私。** 不會向專案傳送任何遙測資料。雲端 AI 預設關閉。

## 安全源於設計

- **AI 從不授權。** AI 可以提出建議或改寫措辭，但不能授予範圍、核准或執行任何操作。
- **人工關卡。** 侵入性檢查需要一位具名人員核准；最嚴格的層級與實際圍堵需要兩位不同的人員。
- **失敗即關閉。** 缺少、無法讀取或遭竄改的設定或紀錄一律視為「否」：實際模式退回演練模式，與封存不相符的紀錄會讓應變室停止更新。
- **唯一一個範圍很窄的自動操作。** 僅在你選擇啟用時：有人使用已登記的誘餌時，Axoltek 可以停用該誘餌，並短暫封鎖使用它的外部位址。其他所有操作都等待人來決定。
- **無遙測。** Axoltek 不會向專案傳送任何內容。除了你掃描的系統與你設定的連接器之外，資料只會透過你開啟的管道離開你的電腦：雲端 AI（預設關閉）、你自己的警示管道（例如 ntfy），以及威脅情資、弱點資料與 AI 模型的下載。
- **嚴格的內容安全政策（CSP）。** 應用程式與報告不載入任何外部指令碼、字型或 CDN。
- **緊急停止。** 一個按鈕即可停止執行，並在有人解除之前拒絕新的執行。

如何回報弱點：[`SECURITY.md`](SECURITY.md)（中文摘要）與 [`SECURITY.md`](../../../SECURITY.md)（以英文版為準）。

## 快速開始

僅在你擁有或已取得書面許可評估的系統上使用 Axoltek。

你需要 Python 3.11 或更新版本。一次性設定請見 [`INSTALL.md`](../../../INSTALL.md)。

**Windows：** 按兩下 `easy-gui.bat`。

**macOS / Linux：**

```bash
bash easy-gui.sh
```

應用程式會透過一個只能使用一次的私人登入連結在瀏覽器中開啟。其他一切（範圍、核准者、測試時段、核准）都在應用程式中完成。手機與平板透過你在應用程式中設定的位址連線到 Axoltek。根據預設，警示服務只在這台電腦上接聽；在讓手機能夠連線之前，請先閱讀[已知限制](../../../DISCLAIMER.md#known-limitations)。

態勢掃描與報告可在 Windows、macOS 與 Linux 上執行。實際圍堵目前需要 Windows，因為連接器的機密保管庫僅支援 Windows。

- 安裝與檢查工具：[`INSTALL.md`](../../../INSTALL.md)
- 第一次評估，逐步說明：[`QUICKSTART.md`](../../../QUICKSTART.md)
- 淺白易懂的使用者指南：[`docs/user/`](../../user/README.md)
- 完整指南（架構、範圍預設集、安全模型、主控台用法；英文）：[`docs/GUIDE.md`](../../GUIDE.md)

## 法規遵循

Axoltek 協助你的組織在邁向自身稽核的過程中蒐集證據、找出差距。它把發現項目對應到框架控制項，並為稽核人員彙整證據。它不是稽核意見、確信或驗證，使用它也不會讓任何人符合某項標準。依體系逐一說明的如實立場（英文）：[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md)。

## 授權一覽

Axoltek 自有的程式碼、文件與資料採用 [Apache License 2.0](../../../LICENSE)（`Apache-2.0`）授權。

| 事項 | 適用規則 |
|---|---|
| 使用、修改與分享程式碼 | 可用於任何目的，包括商業用途，免費，依據 [Apache License 2.0](../../../LICENSE) |
| 分享副本或修改版時 | 附上 [`LICENSE`](../../../LICENSE)，保留著作權、專利、商標與姓名標示聲明以及 [`NOTICE`](../../../NOTICE) 檔案，並標明你修改過的檔案 |
| Axoltek 的名稱、標誌與吉祥物 | 保留：它們是 Axoltek 的商標，Axoltek 保留其一切權利。Apache License 不授予使用它們的任何權利（第 6 條），但用於說明作品來源及重製 `NOTICE` 檔案的情形除外。請見 [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| 品牌素材（橫幅、插圖、預告影片、標誌檔案） | 保留（保留一切權利）：[`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt)。你可以在本儲存庫未經修改的副本中，或在新聞、評論、教育或研究中，原樣展示它們；你也可以依未經修改的 Axoltek 在應用程式與報告中顯示的樣子展示與分享其標誌。其他用途請洽 `brand@axoltek.net` |
| 第三方元件與資料 | 各自保留其本身的授權：[`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Axoltek 手持裝置韌體 | 不在本儲存庫中，也不受 Apache License 2.0 涵蓋：它屬於專有軟體，未公開發布 |

Axoltek 依據授權第 7 條與第 8 條以「現狀」（「AS IS」）提供，不附帶任何保證；請見 [`DISCLAIMER.md`](../../../DISCLAIMER.md)。關於企業使用、支援或合作的問題，請見 [`SUPPORT.md`](../../../SUPPORT.md)（`licensing@axoltek.net`）。

*本摘要不構成法律意見；以英文版 [`LICENSE`](../../../LICENSE) 為準。*

## 參與貢獻

歡迎貢獻。官方儲存庫由 Axoltek 維護者管理。

- 只有維護者可以合併提取要求，並由其自行決定；維護者可以拒絕或關閉任何提取要求。
- 新功能、新相依套件、對安全關卡的變更或其他較大的變更，請先開一個 issue。小修正、文件與翻譯可以直接提交提取要求。
- 貢獻依據 Apache License 2.0 與一份簡短、輕量的 [Contributor License Agreement](../../../CLA.md)（CLA，2.0 版）接受：你保留作品的著作權，並授予 Axoltek 使用它的廣泛授權，包括在未來的版本中。在拉取請求範本中勾選核取方塊即表示同意。每個提交還需要一行 DCO `Signed-off-by:`。
- 自動化或無人值守的提取要求（鏡像同步、機器人重構、無人值守的 AI 代理）會不經審查直接關閉。唯一的例外是本專案自己的 Dependabot 更新。
- 你可以依據 Apache License 2.0 分叉本儲存庫。如果散布或公開修改後的版本，它必須使用自己的名稱，並移除或替換品牌素材。任何分叉、鏡像或同步都不是 Axoltek 的官方來源，變更只能透過一般且經過審閱的拉取請求回到本儲存庫。

非常歡迎你協助解決[已知限制](../../../DISCLAIMER.md#known-limitations)。

請閱讀中文摘要 [`CONTRIBUTING.md`](CONTRIBUTING.md)，以及英文的 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)、[`GOVERNANCE.md`](../../../GOVERNANCE.md) 與 [`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md)。問題與協助：[`SUPPORT.md`](../../../SUPPORT.md)。

## 安全

請透過 GitHub 私密弱點回報或 `security@axoltek.net` 私下回報弱點，切勿在公開 issue 中回報。詳情與回應目標：[`SECURITY.md`](SECURITY.md)（摘要）與 [`SECURITY.md`](../../../SECURITY.md)（英文）。

## 翻譯

以英文文字為準。其他九種語言為機器翻譯，尚未經母語人士審閱；非常歡迎提供修正。只有英文版的 [`LICENSE`](../../../LICENSE)、[`NOTICE`](../../../NOTICE)、[`CLA.md`](../../../CLA.md)、[`TRADEMARKS.md`](../../../TRADEMARKS.md)、[`DISCLAIMER.md`](../../../DISCLAIMER.md) 以及 [`LICENSES/`](../../../LICENSES/) 中的授權條款文字具有約束力；翻譯的摘要僅為方便閱讀，如有出入，以英文文字為準。如何參與：[`TRANSLATING.md`](../TRANSLATING.md)。

## 商標

Axoltek(TM)、其標誌與六角恐龍吉祥物是 Axoltek 的未註冊商標。Apache License 2.0 不授予任何商標權。你可以分叉本儲存庫；如果散布修改後的版本，請標明修改過的檔案，使用不會造成混淆的不同名稱，移除或替換品牌素材，並保留 [`NOTICE`](../../../NOTICE) 檔案。其他產品名稱是其各自擁有者的商標，僅用於說明 Axoltek 可與哪些產品搭配使用，並不表示任何關聯或背書。請見 [`TRADEMARKS.md`](../../../TRADEMARKS.md)。

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) 及貢獻者 · <a href="https://www.axoltek.net">www.axoltek.net</a> · 依據 <a href="../../../LICENSE">Apache License 2.0</a> 授權。以「現狀」（「AS IS」）提供，不附帶任何保證；請見 <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>。此處內容皆不構成法律意見。</sub></p>

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **翻譯說明。** 本頁是為方便閱讀而以機器輔助翻譯的**摘要**。以英文版
> [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) 為準。授權、CLA 與商標條款僅以英文版適用。
> 發現錯誤嗎？歡迎母語人士提供修正，方法請見 [`TRANSLATING.md`](../TRANSLATING.md)。

# 為 Axoltek 做出貢獻（摘要）

歡迎您為 Axoltek 做出貢獻。由於這是一套安全工具，每項貢獻都必須遵守安全規則、通過自動化測試，並在明確的授權下提交。
本摘要不能取代英文全文 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)。

## 貢獻如何被接受（由維護者把關）

官方儲存庫由 Axoltek 維護者管理。決策方式記載於 [`GOVERNANCE.md`](../../../GOVERNANCE.md)。

- **歡迎提交拉取請求（pull request），但只有維護者能合併。** 是否合併由維護者決定。維護者可以不說明理由，
  拒絕或關閉任何拉取請求。
- **大型變更請先討論。** 新功能、新的相依套件、安全控制的變更或其他大型變更，請先開立 issue 或討論。小型修正、
  文件與翻譯可以直接提交拉取請求。
- **沒有自動合併。** 貢獻者無法啟用自動合併或合併佇列。每一次合併都是在審閱完成且 CI 通過之後，由維護者做出的決定。
- **不接受無人看管的自動化。** 自動化或由機器人產生的拉取請求會直接關閉，不予審閱。這包括鏡像或 fork 的同步、
  大量重構、專案本身 Dependabot 設定以外的相依套件機器人，以及在無人看管下開立拉取請求的 AI 代理。由人親自檢查、
  並以自己名義提交的 AI 輔助作品則予以接受。
- **維護者可能會改寫。** 已接受的作品可能會被編輯、壓縮（squash）、拆分或重新提交。您的貢獻會以 `Co-authored-by:`
  行記錄。
- **Fork。** 您可以依據 Apache License 2.0 建立 fork（請參閱 [`LICENSE`](../../../LICENSE)）。如果散布或公開修改後的版本，
  它必須使用自己的名稱，並移除或替換品牌素材（請參閱 [`TRADEMARKS.md`](../../../TRADEMARKS.md)）。任何 fork、鏡像或同步都不是 Axoltek 的官方發行來源。來自 fork 的
  變更只能透過一般且經過審閱的拉取請求合併回來。

## 貢獻的授權：Apache-2.0、輕量 CLA 與 DCO 簽署

Axoltek 採用 Apache License 2.0（`Apache-2.0`，請參閱 [`LICENSE`](../../../LICENSE)）：任何人都可以使用、修改與分享，包括用於
商業目的。開始之前，請閱讀 [`DISCLAIMER.md`](../../../DISCLAIMER.md)（專案狀態與已知限制）。每項貢獻都需要以下兩者：

1. **Contributor License Agreement (CLA)，2.0 版。** 請閱讀 [`CLA.md`](../../../CLA.md)（英文），內容很簡短。您保留作品的著作權，
   並授予 Axoltek 一項廣泛、永久的授權，包括再授權的權利，以及在未來版本中以其他條款發布該貢獻的權利。已依據 Apache-2.0
   發布的內容會繼續以 Apache-2.0 提供。請勾選拉取請求範本中的 CLA 核取方塊以表示同意。未同意 CLA 的貢獻無法合併。
2. **DCO 簽署（Developer Certificate of Origin）。** 每個提交（commit）都需要一行 `Signed-off-by:`。藉此您聲明符合
   Developer Certificate of Origin 1.1（該變更由您撰寫，或您有權提交）。

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   請使用您不介意公開的姓名與電子郵件地址。只有 DCO 並不足夠，也必須同意 CLA。

## 安全規則（重點）

- AI 絕不授權：它不能授予範圍、核准或執行任何東西。
- 不要削弱人工把關、兩人核准或失敗即關閉（fail closed）的行為。
- 不要複製標準的原文（ISO、PCI DSS、SOC 2、CIS 等）。只使用識別碼與簡短標題，並用自己的話說明。
- 不要誇大結果所代表的意義，也不要寫某項目已通過稽核或符合某項標準。請使用「對應到」、「支援」、「與……一致」、
  「準備程度」等措辭（請參閱英文版第 2 節）。
- 不要包含真實的評估資料、認證資料或可識別客戶的資訊。

完整的規則、測試與程式碼風格請見 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)（英文）。
行為準則：[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md)。

*本摘要並非法律意見；以英文版的 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)、[`CLA.md`](../../../CLA.md) 與
[`LICENSE`](../../../LICENSE) 為準。*

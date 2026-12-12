<!-- translation: lang=zh-Hant source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 對手模擬與攻擊對應

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

一項控制措施好不好，要看它面對真實攻擊技術時的表現。這個紫隊技能會對已知的對手行為進行事先約定、不具破壞性的模擬，讓藍隊能逐項技術證明：遙測資料確實被收集，偵測規則確實會觸發。它也會把發現事項對應到 MITRE ATT&CK，讓整個委託使用同一套語言。

**前提條件：**已通過範圍確認；約定的技術清單、範圍內的主機／網段以及藍隊聯絡人已記錄在 `engagement/scope.md` 中；並在 `safety-ruleset` 的約束下作業。在桌前把發現事項對應到 ATT&CK 屬於 Tier 1。**每一次模擬執行都屬於 Tier 2**——每次執行都需要人工明確核准、有約定的技術清單、已告知藍隊、在實驗環境或範圍嚴格限定的目標上進行、只使用不具破壞性的原子測試，並在結束後清理。勒索軟體、抹除型惡意軟體、對真實資料造成影響、竊取認證資訊以及遺留持續性機制，在任何級別都**禁止**——這是對偵測與回應能力的驗證，絕不是真正的攻擊。

## 規劃模擬

- 依據威脅情資剖析（真正針對紐西蘭政府的攻擊）挑選技術，而不是整個矩陣。每一項 ATT&CK 技術都要先以書面方式約定。
- 確認影響範圍：優先使用實驗環境或明確限定範圍的非正式環境目標；在執行任何動作之前，為每一步確定復原和清理方式。
- 告知藍隊的相關負責人（即使在「測試其回應」的演練中不會預先通知每則警示，他們也應知道有一項經授權的演練正在進行）。

## 執行受控、不具破壞性的模擬

- 由團隊執行的範例工具：MITRE CALDERA（經編排、有日誌記錄的模擬），以及透過 Invoke-Atomic 執行的 Atomic Red Team（小型、可審閱、依技術區分的原子測試）。記錄工具及版本，以及實際執行的確切技術 ID。
- 只執行不具破壞性的原子測試；每一個在執行前都要先讀過，跳過任何會損壞資料、降低服務或留下持續性機制的測試。
- 注意：PowerSploit 等舊式攻擊工具組已封存且無人維護——請優先使用仍在維護、附有清理程序的受控模擬框架。
- 每次執行後清除遺留物，並確認目標已恢復到基準狀態。

## 驗證偵測並對應結果

- 針對每一項技術，與 `detection-and-logging-coverage` 配合，確認日誌來源收集到了它、偵測規則有觸發並經過分級處理——這才是真正的目標。
- 把模擬結果和委託中所有其他發現事項都對應到 ATT&CK 戰術與技術，用涵蓋熱度圖而不是大段文字來呈現缺口。

## 記錄發現事項

依照 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：哪項技術、在哪裡（已遮蔽的主機／網段、ATT&CK ID）、證據（是否記錄日誌、是否發出警示、偵測所需時間）、業務影響、修復措施（增加遙測、調校偵測、強化控制措施），以及框架參考（MITRE ATT&CK、NIST CSF 2.0 的「偵測」和「回應」、PTES／OSSTMM 方法論）。任何收集到的機密資訊都依 `safety-ruleset` 處理。

## 使用 Axoltek 執行

Axoltek 不會替您執行 CALDERA 或 Atomic Red Team。它提供兩項小型的內建 Tier 3 偵測檢查、一份由明確標示的無害動作組成的重播計畫，以及報告中對應到 ATT&CK 的攻擊圖。Axoltek 把這些內建檢查視為**Tier 3**（兩位不同的核准人、一張變更工單和一份復原計畫），這比本技能對團隊自行執行之模擬所要求的 Tier 2 更嚴格。

**圖形介面路徑（用 `tools/easy-run.ps1 -Gui` 啟動儀表板）：**

1. 卡片 **「02 · 執行層級與治理」**（標籤 `gui.card_tier`，說明 `tier`）：選擇 Tier 3。
2. **「您核准的 Tier-3 任務（預設不核准任何項目）」**（標籤 `gui.legend_t3`；兩個任務清單的說明都是 `tier.tasks`）：只勾選已約定的任務：
   - `T3-PURPLE-TELEMETRY-01`：在執行 Axoltek 的電腦上執行一個無害的探索指令（`whoami /groups`），並檢查本機日誌記錄和 Defender／Sysmon 是否在運作。它會印出一個供 SOC 使用的關聯 ID。
   - `T3-TELEMETRY-REPLAY-01`：只寫出一份重播**計畫**，不會替您執行任何動作。
3. **「Tier-3 雙重核准治理與稽核紀錄」**（標籤 `gui.tier3_heading`，說明 `tier.tier3`）：兩位不同的核准人、變更工單和復原計畫。此外還必須先手動編輯 `scope.json` 中的 `tier3Governance`。
4. 卡片 **「安全工具」**（標籤 `gui.card_tools`，說明 `tools`）可以安裝 MITRE CALDERA 和 Atomic Red Team。安裝時會附上「僅限授權使用」的警告；執行它們仍然是依本技能 Tier 2 規則、由團隊執行的步驟。
5. 卡片 **「04 · 交付成果與主管中心」**（標籤 `gui.card_deliverables`，說明 `deliverables`）：HTML 儀表板會顯示攻擊圖，以及每個發現事項上的 ATT&CK ID。

**CLI：**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

重播動作包括：`test_account`（有標示的帳戶，硬性有效期最多 4 小時，絕不加入任何群組）、`dns_canary` 和 `owned_endpoint`（僅限 `scope.inScopeDomains` 中組織自有的名稱），以及 `caller_identity`（最多 20 次呼叫，每次間隔至少 3 秒）。對於 `verify-cleanup`，`--output` 是計畫中事後檢查印出的確切文字；只有當這段文字是 `NOT FOUND` 時才會被接受。

**輸出存放位置（委託資料夾）：**

- `replay/replay-plan-<run>.md` 和 `.json`：在時段內手動執行的計畫。
- `replay/replay-results.json`：每個動作的警示 ID 以及清理檢查結果。
- `assets/tier23-validation-results.json`：Tier 3 任務紀錄和證明。
- `assets/attack-graph.json`：隨報告產生的攻擊圖。
- `report/`：產生的報告。

**如何檢查結果（如實說明已證明了什麼）：**

- 在記錄 SOC 結果之前，金絲雀紀錄會顯示 `CANARY_EXECUTED_AWAITING_CONFIRMATION`。只有一份證明才能把它變成 `TELEMETRY_VERIFIED`（警示已觸發）或 `GAP_CONFIRMED`（`-SiemNoAlert`）。本機感測器在運作**並不能**證明 SIEM 發出了警示。
- 重播任務一律記錄為 `NOT_EXECUTED`，因為它由操作人員執行。
- 每次重播後都執行 `overdue`。其中列出的任何一次執行，都表示有測試帳戶已過期卻沒有經過驗證的刪除：請在關閉時段前把它清除。

## 防護規則

- 沒有每次執行的 Tier 2 核准、約定的技術清單和經過測試的清理計畫，就不進行任何模擬。如果執行偏離了已核准的清單，請停下來重新確認。
- 絕不執行破壞性技術、真實的勒索軟體／抹除型惡意軟體、資料竊取，或在演練結束後仍存在的持續性機制——證明一個缺口並不需要造成實際影響。
- 只在範圍內的目標上作業；不要為了展示能走多遠而橫向移動。在 `activity-log.md` 中記錄每一次執行；對不確定的步驟，透過 `engagement-orchestrator` 上報。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | 您核准的 Tier-3 任務（預設不核准任何項目） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 雙重核准治理與稽核紀錄 |
| `gui.card_tools` | Security Tools | 安全工具 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
<!-- labels:end -->

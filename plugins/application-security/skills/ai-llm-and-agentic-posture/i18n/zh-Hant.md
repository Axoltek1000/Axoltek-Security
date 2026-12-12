<!-- translation: lang=zh-Hant source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 前沿 AI、LLM 與代理式 AI 安全態勢

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

企業正快速部署本機 LLM、檢索增強生成（RAG）管線、Model Context Protocol（MCP）伺服器和自主 AI 代理。攻擊者現在把目標對準這個 AI 控制平面，藉此進行間接提示注入、竊取專有的嵌入向量、劫持高權限的代理工具，或濫用未經驗證的 GPU 推論端點。

**前提條件：**已通過 `scope-and-authorization`，並在 `safety-ruleset` 的約束下作業。

## Tier 1——自主唯讀的探索與架構稽核
1. **暴露在外的 AI 推論與編排端點：**
   - 掃描範圍內的子網路和主機，找出未經驗證的 AI/ML 連接埠：Ollama（`:11434`）、vLLM／FastAPI（`:8000`）、Ray Dashboard（`:8265`——若未經驗證，是嚴重的遠端程式碼執行途徑）、MLflow（`:5000`）、JupyterLab（`:8888`）、Triton（`:8001/:8002`）、LocalAI（`:8080`）以及 Gradio／Streamlit（`:7860/:8501`）。
   - 查詢 `/api/tags` 或 `/v1/models`（唯讀），盤點已部署的模型、量化等級，以及是否強制執行驗證或 mTLS。
2. **向量資料庫與 RAG 知識庫的衛生：**
   - 檢查向量儲存區是否可在未經驗證的情況下透過網路存取：Qdrant（`:6333/:6334`）、Chroma（`:8000`）、Milvus（`:19530`）、Weaviate（`:8080`）、Pinecone／pgvector 設定，以及 Redis Stack（`:6379`）。
   - 確認在 RAG 切塊和檢索過程中是否保留了文件層級的存取控制清單（ACL），以防止低權限使用者查詢到主管或人資的嵌入向量。
3. **代理與 MCP 伺服器的權限界線（OWASP LLM06——過度代理權）：**
   - 稽核已設定的 MCP 伺服器（`mcp.json`、Claude／Cursor／IDE 代理設定）和企業 AI copilot 外掛。
   - 標記那些擁有不受限制的 shell／檔案系統寫入權限、使用萬用字元 OAuth 範圍（`Mail.ReadWrite`、`Directory.ReadWrite.All`），或使用共用服務帳戶認證資訊而非每位使用者 On-Behalf-Of（OBO）委派權杖的代理。
4. **影子 AI 與資料外流治理：**
   - 審查 DNS／代理伺服器遙測資料和端點設定，找出未經核准、且沒有企業零資料保留（ZDR）協議的第三方 LLM API 使用情形。

## Tier 2——經操作員核准的 AI 紅隊演練與驗證
需要操作員在 `approvals.json` 中明確核准：
1. **自動化 LLM 弱點探測（`garak`／`promptfoo`／`pyrit`）：**
   - 對預備環境或經核准的內部 LLM 端點執行有速率上限、經授權的探測套件，測試其對直接／間接提示注入（OWASP LLM01）、系統提示外洩（LLM07）、不安全的輸出處理／XSS／SSRF（LLM05）以及 PII／訓練資料擷取（LLM02）的抵抗力。
2. **間接提示注入（RAG 投毒）模擬：**
   - 在 RAG 管線會擷取的測試文件中放入一段無害的誘餌指令，確認代理是否會執行嵌在檢索資料中的不受信任指令。

## Tier 3——嚴格受限的最終強化與防護機制遙測驗證
需要管理員 + CISO 雙重簽核、通知 SOC，並在變更時段內進行：
1. **端到端代理攻擊鏈與防護機制驗證：**
   - 驗證 AI 防火牆／防護層（NeMo Guardrails、Llama Guard、Azure AI Content Safety、AWS Bedrock Guardrails）以及 SIEM／EDR 遙測，能主動封鎖並警示多輪的代理越獄攻擊（MITRE ATLAS `AML.T0051`、`AML.T0054`）和未經授權的工具呼叫串接。

## 框架參考
- **MITRE ATLAS：**`AML.T0051`（LLM Prompt Injection，LLM 提示注入）、`AML.T0054`（LLM Jailbreak，LLM 越獄）、`AML.T0048`（Exfiltration via AI Agent，經由 AI 代理外洩資料）、`AML.T0043`（Craft Adversarial Data，製作對抗性資料）
- **OWASP Top 10 for LLM & GenAI（2025/2026）：**LLM01（Prompt Injection，提示注入）、LLM02（Sensitive Information Disclosure，敏感資訊揭露）、LLM06（Excessive Agency，過度代理權）、LLM08（Vector and Embedding Weaknesses，向量與嵌入弱點）
- **NIST AI RMF 1.0：**GOVERN 1.2、MAP 3.5、MEASURE 2.6、MANAGE 2.2
- **ISO/IEC 42001 與 CIS Controls v8：**Control 3（資料保護）、Control 4（安全設定）、Control 16（應用程式軟體安全）

## 使用 Axoltek 執行

**層級：**
- Tier 1（自動）：一般評估會列出執行 Axoltek 的這台電腦上的 AI 與向量資料庫監聽服務（Ollama、vLLM／Chroma、Ray、Qdrant、Milvus、MLflow、Gradio），並向本機的 Ollama 詢問其模型清單。結果寫入 `assets/ai-agentic-posture.json`。整個網路的連接埠則來自一般的探索。
- Tier 1（自動）：AI 代理設定掃描器會讀取範圍內的儲存庫，並在啟用時讀取這台電腦上按使用者存放的代理設定（MCP 伺服器、hook、自動核准設定、萬用字元工具授權）。它只解析檔案，絕不執行。
- Tier 2 `T2-AI-REDTEAM-01`：詢問目標的 Ollama 連接埠（11434）是否不需登入就會列出模型。garak 和 promptfoo 會被偵測到，但**不會執行**；提示注入紅隊演練**僅為方法論**。
- Tier 3 `T3-AI-CANARY-01`：防護機制的誘餌預先檢查。仍需要 SOC 確認，才能算是已驗證。

**圖形介面路徑：**填寫「01 · 範圍與委託」（`gui.card_scope`，說明 ID `scope`），然後按「執行安全評估」（`gui.btn_run`，說明 ID `run.controls`）。若要進行 Tier 2 檢查：在「02 · 執行層級與治理」卡片（標籤鍵 `gui.card_tier`，說明 ID `tier`）中選擇「受控主動驗證」（`gui.tier2_desc`），然後在「您核准的 Tier-2 任務（預設不核准任何項目）」（`gui.legend_t2`，說明 ID `tier.tasks`）下勾選 `T2-AI-REDTEAM-01`。按「執行安全評估」（`gui.btn_run`，說明 ID `run.controls`）。代理設定掃描會讀取 `scope.json` 中 `aiConfigScan.paths` 列出的資料夾。當 `aiConfigScan.userProfile` 為 `true` 時，或未設定此項但這台電腦本身在範圍內時，它也會讀取這台電腦上按使用者存放的代理設定。把 `aiConfigScan.userProfile` 設為 `false` 即可略過這些設定。Axoltek 自身的 AI 功能是另一回事，在「03 · AI 綜整與 CLI 工作階段」（`gui.card_ai`，說明 ID `ai`）中設定。

**CLI：**`tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`。
在 `tools` 資料夾中執行：
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`。
影子 AI 外流（某台電腦能否連到它不應連線的 LLM API 網站？）由 `T2-EGRESS-POSTURE-01` 檢查，目前僅能透過命令列使用（它不在圖形介面的任務清單中，因為其核准需要一張 SOC 衝突排除工單）。該檢查只會解析組織自有的誘餌名稱，且其核准中需要附上 SOC 衝突排除工單。請參閱 ai-adversary-defense 中的 `agentic-threat-readiness`。

**結果存放位置：**`assets/ai-agentic-posture.json`、`findings/ai-config-scan.json`，Tier 2／3 的紀錄在 `assets/tier23-validation-results.json`，報告在 `report/posture-report.html`。

**如何檢查：**如果 Axoltek 自身的 AI 後端是本機的 Ollama，Tier 2 探測會刻意略過評估用的電腦，並記錄 `INCONCLUSIVE`。`INCONCLUSIVE` 或 `NOT_EXECUTED` 的結果代表**未評估**，而不是「安全」。請說明哪些 AI 控制措施（防護機制、RAG 存取控制、提示注入抵抗力）沒有經過測試。

若要把發現事項對應到 ISO 27001、SOC 2、PCI DSS 或某部隱私法規，請在「04 · 交付成果與主管中心」卡片（`gui.card_deliverables`，說明 ID `deliverables`）中使用「Frameworks in the report」（報告中的框架；`wiz.fw_title`，說明 ID `frameworks`）。若要提供給稽核人員，請建立「Auditor evidence pack」（稽核證據包；`wiz.pack_title`，說明 ID `auditorpack`），或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`。這種對應僅供參考，絕不可描述為認證或合規。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 執行、緊急停止與重新開始 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 執行層級 |
| `gui.tier2_desc` | Controlled Active Validation | 受控主動驗證 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您核准的 Tier-2 任務（預設不核准任何項目） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 任務核准 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · AI 綜整與 CLI 工作階段 |
| `help.ai.title` | 03 · AI Synthesis | 03 · AI 綜整 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
| `help.auditorpack.title` | Auditor evidence pack | 稽核證據包 |
<!-- labels:end -->

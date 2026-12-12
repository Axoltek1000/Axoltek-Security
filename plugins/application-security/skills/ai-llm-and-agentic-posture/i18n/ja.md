<!-- translation: lang=ja source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 最先端の AI、LLM、エージェントのセキュリティ態勢

企業は、ローカルの LLM、検索拡張生成（RAG）のパイプライン、Model Context Protocol（MCP）の
サーバー、自律型の AI エージェントを急速に導入しています。攻撃者はいま、この AI のコントロール
プレーンを狙って、間接的なプロンプトインジェクション、独自の埋め込み（embedding）の収集、高い権限を
持つエージェントのツールの乗っ取り、認証のない GPU 推論エンドポイントの悪用を行っています。

**前提条件：** `scope-and-authorization` が完了し、`safety-ruleset` のもとで作業していること。

## Tier 1：自律実行の読み取り専用の発見とアーキテクチャの監査
1. **露出した AI の推論とオーケストレーションのエンドポイント：**
   - スコープ内のサブネットとホストで、認証のない AI/ML のポートをスキャンします：Ollama
     （`:11434`）、vLLM / FastAPI（`:8000`）、Ray Dashboard（`:8265`。認証がない場合は深刻な RCE の
     経路）、MLflow（`:5000`）、JupyterLab（`:8888`）、Triton（`:8001/:8002`）、LocalAI（`:8080`）、
     Gradio/Streamlit（`:7860/:8501`）。
   - `/api/tags` または `/v1/models` に（読み取り専用で）問い合わせて、導入されているモデル、量子化の
     レベル、認証や mTLS が強制されているかを把握します。
2. **ベクトルデータベースと RAG の知識ストアの衛生管理：**
   - ベクトルストアに認証のないネットワークアクセスがないかを確認します：Qdrant（`:6333/:6334`）、
     Chroma（`:8000`）、Milvus（`:19530`）、Weaviate（`:8080`）、Pinecone/pgvector の設定、
     Redis Stack（`:6379`）。
   - RAG の分割（チャンク化）と検索の間に、文書単位のアクセス制御リスト（ACL）が保たれているかを
     確認します（権限の低いユーザーが役員/人事の埋め込みを照会できないようにするため）。
3. **エージェントと MCP サーバーの権限の境界（OWASP LLM06：Excessive Agency）：**
   - 設定されている MCP サーバー（`mcp.json`、Claude/Cursor/IDE のエージェントの設定）と、企業の
     AI コパイロットのプラグインを監査します。
   - 制限のないシェル/ファイルシステムへの書き込みアクセス、ワイルドカードの OAuth スコープ
     （`Mail.ReadWrite`、`Directory.ReadWrite.All`）、ユーザーごとの On-Behalf-Of（OBO）の委任
     トークンではなく共有のサービスアカウントの資格情報で動作しているエージェントを指摘します。
4. **シャドー AI とデータの外部送信のガバナンス：**
   - DNS/プロキシのテレメトリとエンドポイントの設定を確認し、企業のゼロデータ保持（ZDR）契約のない、
     許可されていないサードパーティの LLM API の利用がないかを調べます。

## Tier 2：オペレーターが承認する AI のレッドチーミングと検証
`approvals.json` でのオペレーターの明示的な承認が必要です。
1. **LLM の脆弱性の自動調査（`garak` / `promptfoo` / `pyrit`）：**
   - ステージングまたは承認された内部の LLM のエンドポイントに対して、速度を制限した認可済みの
     調査スイートを実行し、直接/間接のプロンプトインジェクション（OWASP LLM01）、システムプロンプトの
     漏えい（LLM07）、安全でない出力の処理 / XSS / SSRF（LLM05）、個人情報/学習データの抽出（LLM02）
     への耐性をテストします。
2. **間接的なプロンプトインジェクション（RAG ポイズニング）のシミュレーション：**
   - RAG のパイプラインが取り込むテスト文書の中に無害なカナリアの指示を入れ、取得したデータに埋め
     込まれた信頼できない指示をエージェントが実行するかを確認します。

## Tier 3：厳しく制限された最終のハードニングとガードレールのテレメトリの検証
管理者 + CISO の二重の承認、SOC への通知、変更期間が必要です。
1. **エージェントのキルチェーン全体とガードレールの検証：**
   - AI のファイアウォール/ガードレールの層（NeMo Guardrails、Llama Guard、Azure AI Content Safety、
     AWS Bedrock Guardrails）と SIEM/EDR のテレメトリが、複数ターンにわたるエージェントの
     ジェイルブレイク（MITRE ATLAS `AML.T0051`、`AML.T0054`）と、許可されていないツール呼び出しの
     連鎖を実際にブロックし、アラートを出すことを検証します。

## フレームワークの参照
- **MITRE ATLAS:** `AML.T0051`（LLM Prompt Injection）、`AML.T0054`（LLM Jailbreak）、`AML.T0048`
  （Exfiltration via AI Agent）、`AML.T0043`（Craft Adversarial Data）
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01（Prompt Injection）、LLM02（Sensitive
  Information Disclosure）、LLM06（Excessive Agency）、LLM08（Vector and Embedding Weaknesses）
- **NIST AI RMF 1.0:** GOVERN 1.2、MAP 3.5、MEASURE 2.6、MANAGE 2.2
- **ISO/IEC 42001 と CIS Controls v8:** Control 3（Data Protection）、Control 4（Secure
  Configuration）、Control 16（Application Software Security）

## Axoltek で実行する

**Tier：**
- Tier 1（自動）：通常の評価で、Axoltek を実行しているコンピューター上の AI とベクトルデータベースの
  待ち受け（Ollama、vLLM/Chroma、Ray、Qdrant、Milvus、MLflow、Gradio）を一覧にし、ローカルの Ollama に
  モデルの一覧を問い合わせます。結果は `assets/ai-agentic-posture.json` に保存されます。ネットワーク
  全体のポートは通常の発見で得られます。
- Tier 1（自動）：AI エージェントの設定スキャナーは、スコープ内のリポジトリと、有効にした場合は
  このコンピューターのユーザーごとのエージェントの設定（MCP サーバー、フック、自動承認の設定、
  ワイルドカードのツール許可）を読み取ります。ファイルを解析するだけで、実行することは決して
  ありません。
- Tier 2 `T2-AI-REDTEAM-01`：対象の Ollama のポート（11434）が、ログインなしでモデルを一覧表示するかを
  問い合わせます。garak と promptfoo は検出されますが **実行はされません**。プロンプトインジェク
  ションのレッドチーミングは **手法の説明のみ** です。
- Tier 3 `T3-AI-CANARY-01`：ガードレールのカナリアの事前チェックです。検証済みとして数えるには、
  引き続き SOC の確認が必要です。

**GUI での手順：** 「01 · スコープ & エンゲージメント」（`gui.card_scope`、help id `scope`）を入力し、
「セキュリティ評価を実行」（`gui.btn_run`、help id `run.controls`）を押します。Tier 2 のチェックの
場合：カード「02 · 実行 Tier & ガバナンス」（ラベルキー `gui.card_tier`、help id `tier`）で「管理
された能動的検証」（`gui.tier2_desc`）を選び、「承認する Tier-2 タスク（デフォルトでは何も承認
されません）」（`gui.legend_t2`、help id `tier.tasks`）の下で `T2-AI-REDTEAM-01` にチェックを入れ
ます。「セキュリティ評価を実行」（`gui.btn_run`、help id `run.controls`）を押します。エージェントの
設定のスキャンは、`scope.json` の `aiConfigScan.paths` に記載されたフォルダーを読み取ります。
`aiConfigScan.userProfile` が `true` の場合、またはこの設定を省略した場合はこのコンピューター自体が
スコープ内にあるときに、このコンピューターのユーザーごとのエージェントの設定も読み取ります。
それらをスキップするには `aiConfigScan.userProfile` を `false` にします。Axoltek 自身の AI 機能は
別のもので、「03 · AI 統合 & CLI セッション」（`gui.card_ai`、help id `ai`）で設定します。

**CLI：** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`。
`tools` フォルダーから：
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`。
シャドー AI の外部送信（コンピューターが、到達すべきでない LLM の API サイトに到達できるか）は
`T2-EGRESS-POSTURE-01` でチェックします。これは現在コマンドラインのみです（承認に SOC の衝突回避
チケットが必要なため、GUI のタスク一覧にはありません）。このチェックは組織が所有するカナリアの名前
だけを名前解決し、承認には SOC の衝突回避チケットが必要です。ai-adversary-defense の
`agentic-threat-readiness` を参照してください。

**結果の保存先：** `assets/ai-agentic-posture.json`、`findings/ai-config-scan.json`、
`assets/tier23-validation-results.json` の Tier 2/3 の記録、`report/posture-report.html` の
レポート。

**確認方法：** Axoltek 自身の AI のバックエンドがローカルの Ollama の場合、Tier 2 のプローブは評価用の
コンピューターを意図的にスキップし、`INCONCLUSIVE` を記録します。`INCONCLUSIVE` や `NOT_EXECUTED` の
結果は **評価されていない** という意味であり、「安全」という意味ではありません。どの AI の管理策
（ガードレール、RAG のアクセス制御、プロンプトインジェクションへの耐性）がテストされていないかを
伝えてください。

指摘事項を ISO 27001、SOC 2、PCI DSS、プライバシー法に対応付けるには、カード「04 · 成果物 &
エグゼクティブハブ」（`gui.card_deliverables`、help id `deliverables`）の「レポートに含める
フレームワーク」（`wiz.fw_title`、help id `frameworks`）を使います。監査人向けには「監査人向け証拠
パック」（`wiz.pack_title`、help id `auditorpack`）を作成するか、`tools` フォルダーから
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` を
実行します。この対応付けは手引きであり、認証やコンプライアンスとして説明してはいけません。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `help.scope.title` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 管理された能動的検証 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 タスクの承認 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · AI 統合 & CLI セッション |
| `help.ai.title` | 03 · AI Synthesis | 03 · AI 統合 |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->

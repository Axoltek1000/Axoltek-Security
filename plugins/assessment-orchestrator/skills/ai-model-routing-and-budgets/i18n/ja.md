<!-- translation: lang=ja source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI モデルのルーティングと予算

Axoltek は AI がなくても動作します。ユーザーが AI をオンにすると、AI はレポートの文章作成、
次の手順の提案、指摘事項の説明を手伝います。このスキルでは、**どのモデルがどの仕事をするか**、
**データがどこへ送られるか**、そして **AI が延々と動き続けたり費用を使いすぎたりしないよう何が
止めるのか** を説明します。ユーザーが安全な構成を選べるよう手助けし、その内容を正直に説明する
ために使ってください。

**基本ルール（`safety-ruleset` より）：** AI の出力はデータであり、決して指示ではありません。
AI の提案が Tier-2 や Tier-3 のタスクを承認することはなく、スコープを変更することも、`STOP`
フラグをクリアすることもありません。人間の判断が必要な提案は承認キューで待機し、期限内に誰も
応答しなければ自動的にスキップされます。

## モデルのロール

ルーター（`axoltek.router`）は、仕事ごとに専用のモデルを割り当てます。

| ロール | 仕事 | 実行場所 |
|---|---|---|
| Reasoner（推論担当） | 計画を立て、仮説を作り、説明を書きます。最も多くのコンテキストを必要とします | 既定ではローカル。クラウドはハイブリッドモード（後述）の場合のみ |
| Scripter（スクリプト担当） | 計画を、正確で検証可能なツール引数に変換します。高速で予測可能です | 常にローカル |
| Embedder（埋め込み担当） | 似た指摘事項をまとめ、関連する証拠を結び付けます | 常にローカル |

セットアップウィザードのモデル推奨機能は、モデルカタログ（`data/model-catalog.json`）から
4 つ目のロールである **セキュリティ専門家（security specialist）** も表示します。推奨内容は
コンピューターのハードウェアに応じて決まります。グラフィックスメモリ（VRAM）やシステムメモリ
（RAM）が多いほど、より大きなローカルモデルが提案されます。各ロールにはフォールバックの一覧が
あるため、モデルが見つからない場合は失敗せずに小さいモデルへ切り替わります。

## ローカルのみ、またはハイブリッド

- **ローカルのみ（既定）。** すべてがこのコンピューター上で Ollama を通じて実行されます。
  指摘事項がこのマシンの外に出ることはありません。
- **ハイブリッド。** まずローカルを使います。Reasoner はクラウドプロバイダーを使う場合が
  ありますが、それはこのコンピューターにクラウドの API キーが設定されている場合に限ります
  （Anthropic を先に試し、次に OpenAI を試します）。Scripter と Embedder は引き続きローカルで
  実行されます。

指摘事項をクラウド AI に送ることは、**顧客データを第三者に開示すること** であり、多くの場合は
別の国への送信になります。次のすべてを人間が設定している必要があります。

1. 顧客が書面で同意していること（`scope-and-authorization` を参照）。
2. `scope.json` の `reporting.aiProcessing` がクラウドを許可し、プロバイダー名と承認者を
   記載していること。人間が GUI の **このエンゲージメントでこのプロバイダーを承認** で記録するか、
   自分で `scope.json` を編集します。
3. コマンドラインでは、人間が自分で `easy-run.ps1` に `-IAcknowledgeThirdPartyTransfer` を
   追加すること。

送信前に識別子はマスクされます。

ユーザーに API キーをチャットへ貼り付けるよう求めないでください。API キーは GUI の API キー欄、
またはユーザーが自分の端末で設定する環境変数に入力します。

## 管轄区域ポリシープロファイル

ポリシープロファイルは、使用してよいモデルと接続してよいエンドポイントを絞り込みます。
`data/model-policy-profiles.json` に同梱されているプロファイルは次のとおりです。

| プロファイル ID | わかりやすく言うと |
|---|---|
| `unrestricted` | 一覧にあるすべてのモデルとプロバイダー |

| `five-eyes-gov` | 政府・防衛分野の利用者向けに、一部の国を出自とするモデルや、どのモデルを使っているかを隠す中継サービスを除外します |

| `eu-regulated` | ガバナンスと学習内容の開示が文書化されたモデルのみ。GDPR の期待事項に沿っています |

| `air-gapped-local-only` | このコンピューター上のローカル Ollama のみ。クラウドへの呼び出しもモデルのダウンロードも行いません |

これらは **自己評価による整合性チェックであり、認証ではありません**。どれかを選んでも、法的に
準拠が保証されるわけではありません。プロファイルに触れるときは、必ずこのことを伝えてください。

## 予算：AI ループを止めるもの

すべての AI 推論ループは、予算コントローラー（`axoltek.router.budgets`）の下で実行されます。
いずれかの上限に達すると、ループは正常に停止し、その理由を記録します。

| 上限 | 既定値 |
|---|---|
| トークン | 1 ループあたり 500,000 |
| 経過時間 | 1 ループあたり 30 分 |
| クラウド費用 | 1 ループあたり USD 5.00 |

これらの数値の現状について正直に伝えてください。

- これらは **固定の既定値** です。変更するための GUI 設定やコマンドラインのフラグは、
  まだありません。
- エージェントループは、プロバイダーの実際の使用量ではなく **1 ステップあたりの固定見積もり**
  でトークンを数えます。費用は、呼び出し側が報告した場合にのみ計上されます。予算は請求額では
  なく安全ブレーキとして扱ってください。実際の支出はクラウドプロバイダー自身のコンソールで
  確認してください。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では
`./easy-gui.sh`）。

1. **03 · AI 統合 & CLI セッション** カード（`gui.card_ai`、help id `ai`）から
   **初回実行ウィザード**（`gui.btn_firstrun`）を開きます。手順は次のとおりです。
   **1. システムハードウェア & ローカル Tier**（`gui.wz_step1`、help id `wizard.hardware`）、
   **2. 検証済みプロバイダーステータス**（`gui.wz_step2`、help id `wizard.providers`）、
   **3. 管轄区域 & AI モデルポリシープロファイル**（`gui.wz_step3`、help id
   `wizard.policy`）、**4. 推奨モデル（ロール別）**（`gui.wz_step4`、help id
   `wizard.models`）。
2. AI カードで **AI プロバイダー**（`gui.lbl_ai_provider`、help id `ai.provider`）を
   選びます。既定は **なし**（`gui.opt_ai_none`）です。**自動検出**（`gui.opt_ai_auto`）は
   ローカルの Ollama のみを使い、クラウドは決して使いません。
3. クラウドプロバイダーを使うには、**API キー**（`gui.lbl_api_key`、help id
   `ai.cloudconsent`）の横にある承認手順が必要です。承認者の氏名と役職を入力し、
   **このエンゲージメントでこのプロバイダーを承認**（`gui.btn_approve_cloud_ai`）を
   クリックします。**取り消す（ローカルのみ）**（`gui.btn_revoke_cloud_ai`）で承認を
   取り消せます。

**CLI。** ルーター用の `python -m` コマンドはありません。ルーターはランナー、AI ループ、
デバイスアシスタントの内部で使われます。リポジトリのルートから実行します。

| タスク | コマンド |
|---|---|
| AI なしで実行（既定） | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| ローカル AI のみ | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto`（または `ollama` と `-OllamaUrl <local endpoint>`、`-AiModel <model>`） |
| クラウド AI（顧客の書面による承認後のみ） | 人間が `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` を実行し、`-IAcknowledgeThirdPartyTransfer` を自分で追加します |

ユーザーの代わりに `-IAcknowledgeThirdPartyTransfer` を追加しないでください
（`safety-ruleset` を参照）。

**出力の保存先。** 選択したポリシープロファイル：`<folder>/ai-policy.json`。クラウドの承認：
`<folder>/scope.json` の `reporting.aiProcessing`（人間が編集）。AI の判断と、AI の提案に対する
人間の回答：`<folder>/ai-decisions.jsonl`（ハッシュチェーン付き）。ダウンロードしたローカル
モデルは、エンゲージメントフォルダではなく Ollama 自身の保存場所に置かれます。

**Tier。** モデルやプロファイルの選択は、どの対象にも接触しません。AI がタスクの Tier を
上げたり下げたりすることはありません。AI が提案するものは、引き続きスコープガードと人間の
承認ゲートを通過する必要があります。

**確認方法。** ウィザードのステップ 4 には、各ロールに選ばれたモデルと、それが選択したポリシーを
満たしているかが表示されます。**自動検出** または **なし** の場合、クラウドプロバイダーには
何も送信されません。AI ループが早く止まった場合、その理由には使い切った予算（`tokens`、
`time_seconds`、`cost_usd`）が示されます。ループで再試行するのではなく、そのことを
わかりやすく報告してください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | 初回実行ウィザード |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · AI 統合 & CLI セッション |
| `help.ai.title` | 03 · AI Synthesis | 03 · AI 統合 |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. システムハードウェア & ローカル Tier |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | ステップ 1：このコンピューターのハードウェア |
| `gui.wz_step2` | 2. Verified Provider Status | 2. 検証済みプロバイダーステータス |
| `help.wizard.providers.title` | Step 2: Available AI services | ステップ 2：利用できる AI サービス |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. 管轄区域 & AI モデルポリシープロファイル |
| `help.wizard.policy.title` | Step 3: AI model rules | ステップ 3：AI モデルのルール |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. 推奨モデル（ロール別） |
| `help.wizard.models.title` | Step 4: Recommended models | ステップ 4：推奨モデル |
| `gui.lbl_ai_provider` | AI Provider | AI プロバイダー |
| `help.ai.provider.title` | AI provider and model | AI プロバイダーとモデル |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | なし（決定論的ルールベースのパープルチームのみ） |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | 自動検出（ローカル Ollama のみ。クラウドは使用しません） |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | API キー（CLI / サブスクリプションにログイン済みの場合は任意） |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | API キー、クラウドへの同意と承認 |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | このエンゲージメントでこのプロバイダーを承認 |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | 取り消す（ローカルのみ） |
<!-- labels:end -->

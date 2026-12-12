<!-- translation: lang=ja source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# クラウドの態勢レビュー

クラウドの侵害のほとんどは、巧妙なエクスプロイトではなく設定に原因があります。公開されたバケット、
権限が多すぎるロール、公開されたデータベース、無効にされたログなどです。このスキルは、組織自身の
サブスクリプション/アカウント/プロジェクトの *コントロールプレーンと設定* をレビューし、ほかの
誰かより先にそうした不備を見つけます。これは読み取り専用のベンチマークレビューであり、攻撃では
ありません。

**前提条件：** スコープの確認が完了し、スコープ内のアカウント/サブスクリプション/プロジェクトが
`engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。最小権限の監査ロール
（例：AWS `SecurityAudit`/`ViewOnlyAccess`、Azure `Reader`/`Security Reader`、GCP `roles/viewer` +
`securityReviewer`）による読み取り専用の設定/API のレビューは Tier 1 で、自律実行です。リソースの
変更や指摘事項の悪用は、すべて Tier 2（人による承認）です。サービス妨害、破壊的な操作、データの
持ち出しは、どの Tier でも禁止されています。事業者自身のペネトレーションテストのポリシーに従って
ください。AWS、Azure、GCP はそれぞれテストのルールを公開しており、事前の通知が必要なテストも
あります。パッシブな設定レビューには通常不要ですが、能動的な手順の前には必ず確認してください。

## コントロールプレーンをレビューする

1. **ID とアクセス（最小権限）。** IAM/RBAC を列挙します：権限が多すぎるロール、ワイルドカード
   （`*`）のアクション/リソース、使われていない、または長期間有効なアクセスキー、古いプリンシパル、
   アカウント間の信頼、権限昇格の経路。ルート/緊急用アカウントとすべての特権 ID に MFA があることを
   確認し、ジャストインタイムにすべき常設の管理者を指摘します。
2. **公開による露出。** 公開されたストレージ（公開の S3 バケット / Azure の BLOB コンテナー / GCS
   バケット）、公開されたディスクのスナップショット/AMI/イメージ、`0.0.0.0/0` に開いたセキュリティ
   グループ / NSG / ファイアウォールのルール、インターネットから到達できるデータベースや管理ポート。
3. **暗号化と鍵の管理。** ストレージ/ボリューム/DB の保存時の暗号化と通信時の暗号化、顧客管理の鍵と
   事業者管理の鍵、鍵のローテーション、保管庫のアクセスポリシー（KMS / Key Vault / Cloud KMS）。
4. **ログと監視。** CloudTrail / Azure Monitor + アクティビティログ / Cloud Logging がアカウントと
   リージョン全体で有効か、ログの完全性/保持期間、指摘事項がネイティブの態勢管理サービスに表示
   されるか。
5. **ネットワークのセグメンテーション。** VPC/VNet の設計、サブネット/階層の分離、ピアリングと外向きの
   経路、機密性の高いワークロードが適切に分離されているか。
6. **秘密情報とメタデータ。** インスタンスのユーザーデータ/メタデータ、起動テンプレート、環境設定、
   IaC に埋め込まれた秘密情報。インスタンスメタデータサービスの状態（例：IMDSv2 の強制）。

## ツール（チームで実行、読み取り専用、例示）

ScoutSuite や Prowler などのマルチクラウドの監査ツールと、クラウドネイティブの態勢管理サービス
（AWS Security Hub、Microsoft Defender for Cloud、GCP Security Command Center）を監査ロールで
実行します。結果を該当する CIS のクラウドベンチマーク（AWS/Azure/GCP Foundations）に対応付けて、
基準からのずれを測定します。レポートのために、ツール + バージョン + ベンチマークのバージョンを記録
します。これらはすべて読み取り専用（Tier 1）です。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（アカウント/
リソースの識別子はマスクする）、証拠（API 呼び出しまたはコンソールのパス + どのベンチマークの
チェックに失敗したか）、ビジネスへの影響、対処（具体的な設定の変更）、フレームワークの参照（CIS
クラウドベンチマークの管理策 ID と CIS Controls v8 の 3（Data Protection）、4（Secure
Configuration）、5（Account Management）、6（Access Control）、NZISM のクラウドセキュリティの
ガイダンス、NZ PSR、NIST CSF 2.0）。根本原因で重複を除きます（40 個のリソースにまたがる 1 つの誤った
ガードレールは、影響件数を付けた 1 つの指摘事項です）。未検証の検出は、確認するまで `candidate`
（もっともらしい）とします。

## 安全上の注意

- 既定では読み取り専用です。指摘事項を示すためにリソースを変更、無効化、削除してはいけません。
  Tier 2 の承認を待ち、読み取り専用の証明を優先してください。
- 事業者のペネトレーションテストのポリシーを守り、必要な場合は通知してください。パッシブなレビュー
  だからといって省略してよい理由にはなりません。
- 露出を証明するために、ストレージや DB から実際のデータを取り出したりコピーしたりしてはいけません
  （禁止）。代わりに、設定から露出を説明してください。
- 監査ロールの資格情報は `safety-ruleset` に従って扱い、どこにも貼り付けないでください。触れた
  アカウント/プロジェクトはすべて `activity-log.md` に記録します。
- インターネットに公開された露出は `external-exposure-and-ddos-resilience` に渡し、ID の詳細は
  `identity-assessment` から取得し、スコープは `asset-discovery` から取得し、`risk-scoring` で
  スコアを付け、進捗を `engagement-orchestrator` に報告します。

## Axoltek で実行する

Axoltek は、このレビューのうち読み取り専用の収集の部分を **AWS** と **Microsoft Azure** について
自動化し、**Entra ID** と **Google Cloud** については基本的なサインインのプローブを行います。収集
ツールの詳しい説明（それぞれが何を読み取るか、制限、トラブルシューティングの方法）は、
`cloud-control-plane-collection` スキルにあります。上記の判断の手順（最小権限の設計、
セグメンテーション、ベンチマークへの対応付け、根本原因による重複の除去）は、引き続きあなたの
作業です。

**Tier。** クラウドの収集は、読み取るだけですが **Tier 2** の認証付きチェックです。次のすべてを
満たす場合にのみ実行されます：実行が Tier 2 以上であること、事業者が `scope.json`
（`credentialedScope.cloudTenants`）で認可済みとしてチェックされていること、その事業者の読み取り
専用の資格情報がこの実行に提供されていること。どれか 1 つでも欠けると、その事業者はスキップされ、
理由が記録されます。クラウドのリソースを変更することは決してありません。

**資格情報。** クラウドのキー、クライアントシークレット、パスワードをこのチャットに入力したり
貼り付けたりするようユーザーに求めてはいけません。また、コマンドライン、スクリプト、リポジトリ内の
ファイルに書いてもいけません。ユーザーは GUI の入力欄に（または自分のターミナルのセッションで事業者の
標準の環境変数として）入力します。資格情報はその実行のためだけに使われ、その後消去されます。
専用の読み取り専用の ID を作成するようユーザーに依頼してください：AWS は `SecurityAudit` +
`ViewOnlyAccess`、Azure は `Reader` + `Security Reader` と Entra の `Global Reader`、GCP は
`Security Reviewer` + `Cloud Asset Viewer`。

**GUI での手順。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **01 · スコープ & エンゲージメント**（`gui.card_scope`、help id `scope`）でエンゲージメントを
   選ぶか作成します。
2. **02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`）で Tier 2 を選びます。
3. **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`、help id `cred.wizard`）で
   **クラウド / ハイブリッド環境を検出しました**（`gui.env_cloud_detected`、help id `cloud.cloud`）を
   探します。お使いのクラウドが検出されなかった場合は、**自分の環境には次のものも含まれる…**
   （`gui.env_more_summary`、help id `cloud.manual`）を開き、**AWS**、**Microsoft Entra / Azure**、
   **Google Cloud** のいずれかにチェックを入れます。
4. **{provider} の読み取り専用の探索を承認する**（`js.cloud_authorize`）にチェックを入れ、表示される
   読み取り専用の資格情報の入力欄を埋めます。
5. **セキュリティ評価を実行**（`gui.btn_run`）を押します。
6. **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）で結果を
   確認します。**レポートに含めるフレームワーク**（`wiz.fw_title`、help id `frameworks`）で、
   クラウドの指摘事項を ISO 27001:2022、SOC 2、PCI DSS v4.0.1、NIST CSF 2.0、NZISM に対応付け、
   **監査人向け証拠パック**（`wiz.pack_title`、help id `auditorpack`）で証拠を監査人に引き渡します。

**CLI。** リポジトリの `tools` フォルダーから実行します。

| 作業 | コマンド |
|---|---|
| クラウドの収集を含むガイド付きのフル実行 | `./easy-run.ps1 -Tier 2`（資格情報は自分のセッションの環境変数として設定） |
| 既存のエンゲージメントでクラウドの収集のみ | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| デモの印付け（開発者向け。実際の資格情報で実際のクラウドにサインインし、印の付いた F-CPOST の結果は実際のレポートから除外されます） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| クラウドアカウントが自分のものであることを記録 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| レポートを作り直す | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| 監査人向け証拠パックを作成 | `python -m axoltek.report.cli auditor-pack <engagement>` |

CLI の場合は、まず `scope.json` にテナントを追加します。例：
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`。

クラウドの収集ツールには、オフラインのサンプルデータのモードはありません。`--demo-mode` でも実際の
API 呼び出しは止まりません。所有の記録では、エンゲージメントフォルダーは `--scope` から取得されます。
`--cloud-target` の事業者の接頭辞は `aws`、`azure`、`gcp` のいずれかである必要があり（Entra の
テナントにはテナント ID と `azure` を使います）、`--recorded-by` は空にできず、コマンドは `PASS` と
表示するはずです。

**出力の保存先**（エンゲージメントフォルダー内）：

- `findings/F-CLOUD-NN.md`：アカウントの概要から得た AWS の ID の基本事項（ルートの MFA、ルートの
  アクセスキー、MFA のない IAM ユーザー）。Entra と Google Cloud では、既定のプローブは読み取り専用の
  サインインが機能することを確認するだけで、それだけで指摘事項は作成されません（Entra を詳しく
  調べるには `entra-m365-review` を使ってください）。
- `findings/F-CPOST-NN.md`：コントロールプレーンの態勢（Security Hub、Inspector、Config、Defender for
  Cloud、Resource Graph、インターネットに開いたセキュリティグループ / NSG、Kudu/FTP の発行資格情報、
  ストレージの共有キーアクセス、サービスの条件のない `iam:PassRole`、古いアクセスキー）。
- `assets/cloud-tenant-posture.json`：事業者ごとの件数と収集のエラー。
- `assets/inventory.json`：資産の一覧に統合されたクラウドのリソース。
- `findings/telemetry-prereqs.json`：CloudTrail と Azure の診断設定が有効かどうか（pass、fail、
  not assessed）。
- `report/`：作成されたレポートと、作成した場合は `report/auditor-evidence-pack.zip`。

**確認方法。** 実行ログには段階ごとに 1 行が表示されます。例：
`cloud control-plane posture: N finding(s), M asset(s) (...)`。`assets/cloud-tenant-posture.json` を
開いてください。事業者に `errors` の項目がある場合、その部分は評価されていません（CLI がない、
サインインの失敗、タイムアウト）。これは「問題なし」と同じではありません。レポートにそのことを
書いてください。クラウドの指摘事項は、状態 `candidate`、確からしさ `confirmed (credentialed
read-only)` で書かれます。事業者の API がその状態を報告していますが、確認済みの指摘事項として数える
前に、トリアージで人が確認します。推測したものも `candidate` のままです。`--demo-mode` で synthetic の
印が付いた結果（F-CPOST の指摘事項と資産のみで、F-CLOUD は対象外）は、実際のクラウドアカウントから
得たものであっても、実際のレポートから除外されます。

**正直な制限事項。** 既定の CLI の実行処理は、実際のクラウドアカウントではテストされていません。
ルールは記録された事業者の応答でテストされています。AWS のチェックにはキーの環境変数が必要です
（プロファイルや SSO のサインインだけでは資格情報の条件を満たしません）。Azure のコマンドは `az`
CLI 自身のサインイン済みのセッションを使うため、先に `az` に読み取り専用の ID でサインインして
ください。Google Cloud は基本的なプロジェクトのプローブのみ（詳しい収集ツールはまだありません）
なので、GCP はネイティブの Security Command Center でレビューしてください。結果には上限があります
（例：Security Hub の検出結果 200 件、リソース 500 件）。非常に大規模な環境では、ネイティブの態勢
管理サービスも必要です。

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | クラウド / ハイブリッド環境を検出しました |
| `help.cloud.cloud.title` | Cloud accounts | クラウドアカウント |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 自分の環境には次のものも含まれる…（自動検出されない場合は手動で表示） |
| `help.cloud.manual.title` | My environment also includes... | 自分の環境には次のものも含まれる... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | {provider} の読み取り専用の探索を承認する |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->

<!-- translation: lang=ja source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# クラウドのコントロールプレーンの収集

クラウドのアドレスは常に変わり、NAT の背後にあるため、クラウドの IP 範囲をスキャンしても時間が
かかるうえ、全体像のほとんどを見逃します。代わりに Axoltek は、**読み取り専用** の ID を使って、
クラウド事業者自身の管理 API に何が設定されているかを問い合わせます。このスキルはそうした収集
ツールを動かします。`cloud-posture-review` はより広い手法（何を探し、どう判断するか）で、このスキルは
「ツールの実行方法と出力の読み方」を補うものです。

**前提条件：** スコープの確認が完了し、クラウドのアカウントやサブスクリプションが
`engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。収集は **Tier 2** の
認証付きチェックです。読み取るだけですが、顧客のクラウドにサインインするため、人が承認します。
何かを作成、変更、削除することは決してありません。指摘事項を悪用したりリソースを変更したりする
ことは、このスキルの範囲外です。

## 収集ツールが読み取るもの

すべてのコマンドは、実行前に読み取り専用の許可リスト（`get`、`list`、`describe`、`show`、`query` の
動詞のみ）を通ります。書き込みのように見えるものはすべて拒否されます。

| 事業者 | 読み取り専用の情報源 | 出力 |
|---|---|---|
| AWS | `sts get-caller-identity`、Security Hub の有効な検出結果、Inspector2 の有効な検出結果、Config の非準拠ルール、EC2 のインスタンスとセキュリティグループ、IAM の認可の詳細、最新の IAM 認証情報レポート（ツールが生成することはありません）、CloudTrail の証跡とイベントセレクター | `findings/F-CPOST-NN.md`、クラウドの資産、テレメトリのチェック |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md`（ルートの MFA、ルートのアクセスキー、MFA のない IAM ユーザー） |
| Azure（「Microsoft Entra / Azure」にチェック） | `account show`、Defender for Cloud の評価、Resource Graph（リソース、NSG、Web アプリ、ストレージアカウント）、サブスクリプションの診断設定 | `findings/F-CPOST-NN.md`、クラウドの資産、テレメトリのチェック |
| Entra ID、Google Cloud | それぞれサインインのプローブを 1 回 | アクセスの確認のみ。プローブだけでは指摘事項は作成されません |

そのデータに適用されるコントロールプレーンのルール：

- SCM/Kudu または FTP の基本発行資格情報が許可されている Azure App Service。
- 共有キーアクセスが無効になっていない Azure Storage。
- `iam:PassedToService` の条件なしで `iam:PassRole` を許可する AWS IAM のポリシー。
- 90 日より古い AWS のアクセスキーと、すべてのルートのアクセスキー。
- 管理用またはデータベースのポート（SSH、RDP、SMB、SQL など）が `0.0.0.0/0` に開いている
  セキュリティグループ / NSG。指摘事項としても、資産上にも表示されます。

テレメトリの前提条件（チェックとして `pass` / `fail` / `not_assessed` で記録）：
`D0-AWS-CLOUDTRAIL-MULTIREGION`、`D0-AWS-CLOUDTRAIL-DATA-EVENTS`、`D0-AZ-ACTIVITY-LOG-DIAG`、
`D0-ENTRA-DIAG-SETTINGS`（許可された読み取りの動詞では読み取れないため、常に `not_assessed`）。

## 資格情報：安全な取り扱い

- **キー、クライアントシークレット、パスワードをこのチャットに入力したり貼り付けたりするよう
  ユーザーに求めてはいけません。** コマンドライン、スクリプト、`scope.json`、リポジトリ内のどの
  ファイルにも書いてはいけません。ユーザーがチャットで提供しようとしたら、やめるよう伝え、変更
  （ローテーション）を勧めてください。
- 専用の読み取り専用の ID を依頼します：AWS は `SecurityAudit` + `ViewOnlyAccess`、Azure は
  `Reader` + `Security Reader`、Entra は `Global Reader`、GCP は `Security Reviewer` +
  `Cloud Asset Viewer`。所有者や管理者の ID は決して使いません。
- GUI では、資格情報の入力欄は実行時に入力され、事業者の標準の環境変数として実行に渡され、保存
  されることはなく、実行が終わると消去されます。
- `scope.json` には、*どの* 事業者が認可されているか（`credentialedScope.cloudTenants`）だけが保存
  され、秘密情報は保存されません。

## Axoltek で実行する

**GUI での手順。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **01 · スコープ & エンゲージメント**（`gui.card_scope`、help id `scope`）：エンゲージメントを
   選びます。
2. **02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`）：Tier 2 を選びます。Tier 2
   未満では、収集ツールは自動的にスキップします。
3. **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`、help id `cred.wizard`）：
   **クラウド / ハイブリッド環境を検出しました** のパネル（`gui.env_cloud_detected`、help id
   `cloud.cloud`）に、検出されたクラウドが一覧表示されます。お使いのクラウドがない場合は、
   **自分の環境には次のものも含まれる…**（`gui.env_more_summary`、help id `cloud.manual`）を開き、
   **AWS**、**Microsoft Entra / Azure**、**Google Cloud** のいずれかにチェックを入れます。
4. **{provider} の読み取り専用の探索を承認する**（`js.cloud_authorize`）にチェックを入れます。これに
   より、認可が `scope.json` に記録されます。表示される読み取り専用の資格情報の入力欄を埋めます
   （AWS はキー ID、シークレット、任意でリージョン。Azure はクライアント ID、テナント ID、
   シークレット。または GCP のサービスアカウントのキーファイルのパス）。
5. **セキュリティ評価を実行**（`gui.btn_run`）を押します。
6. **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）で確認し、
   **レポートに含めるフレームワーク**（`wiz.fw_title`、help id `frameworks`）で指摘事項を対応付け、
   **監査人向け証拠パック**（`wiz.pack_title`、help id `auditorpack`）で証拠を引き渡します。

**CLI。** `tools` フォルダーから実行します。まず、`scope.json` に認可を追加します。例：
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`（事業者：`aws`、`azure` または
`entra`（どちらも Azure の Defender/Resource Graph の収集ツールを実行し、`entra` は Entra の
サインインのプローブも実行します）、`gcp`。GUI の「Microsoft Entra / Azure」のチェックは `entra` を
書き込みます）。事業者の標準の環境変数は、ファイルやチャットではなく、あなた自身のターミナルの
セッションで設定してください。Azure の場合は、Azure のコマンドが CLI 自身のセッションを使うため、
`az` CLI にも読み取り専用の ID でサインインしてください。

| 作業 | コマンド |
|---|---|
| ガイド付きのフル実行 | `./easy-run.ps1 -Tier 2` |
| 既存のエンゲージメントで収集ツールのみ | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| デモの印付け（開発者向け。実際の資格情報で実際のクラウドにサインインし、印の付いた F-CPOST の結果は実際のレポートから除外されます） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| クラウドアカウントが自分のものであることを記録 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| レポートを作り直す | `python -m axoltek.report.cli render <engagement>` |
| 保存した証明書の透明性（CT）のエクスポートから、忘れられたポータルの手がかりを作る（オフライン、確認済みドメインのみ） | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

クラウドの収集ツールには、オフラインのサンプルデータのモードはありません。`--demo-mode` でも実際の
API 呼び出しは止まりません。所有の記録では、エンゲージメントフォルダーは `--scope` から取得されます。
`--cloud-target` の事業者の接頭辞は `aws`、`azure`、`gcp` のいずれかである必要があり（Entra の
テナントにはテナント ID と `azure` を使います）、`--recorded-by` は空にできず、コマンドは `PASS` と
表示するはずです。

ランナーも相関フェーズで同じモジュールを呼び出しますが、本当の Tier 2 以上の実行で、クラウドの
資格情報の変数がある場合に限ります。

**出力の保存先**（エンゲージメントフォルダー内）：

- `findings/F-CLOUD-NN.md` と `findings/F-CPOST-NN.md`：レポートのスキーマの指摘事項で、アカウントと
  リソースの識別子はマスクされます。
- `assets/cloud-tenant-posture.json`：事業者ごとのアカウント（マスク済み）、件数、`errors`。
- `assets/inventory.json`：資産の一覧に統合されたクラウドのリソース。
- `findings/telemetry-prereqs.json`：D-0 のテレメトリのチェック。ほかのフェーズが書くホストの
  チェックと統合されます（各処理は自分のチェック ID だけを置き換えます）。
- `assets/cloud-posture.json`：別の、古い Tier 1 のチェックで、`scope.json` の `cloudScope` に記載
  された ID について、このコンピューターですでにサインインしているクラウド CLI のセッションだけを
  確認します。この 2 つを混同しないでください。

**確認方法。**

1. 実行すると `cloud IAM posture: ...` と
   `cloud control-plane posture: N finding(s), M asset(s) (...)` が表示されます。
   `needs Tier 2+; skipped`、`no authorized AWS/Azure tenants in scope; skipped`、
   `skipped (no creds)` などの注記で、どの条件が満たされなかったかが正確に分かります。
2. `assets/cloud-tenant-posture.json` を開きます。`errors` の項目（CLI がインストールされていない、
   サインインの失敗、タイムアウト、解析できない出力）がある場合、その情報源は **評価されていません**。
   「指摘事項なし」ではなく、対象範囲の抜けとして報告してください。
3. クラウドの指摘事項は、状態 `candidate`、確からしさ `confirmed (credentialed read-only)` で書かれ
   ます。事業者の API がその状態を報告していますが、確認済みの指摘事項として数える前に、トリアージで
   人が確認します。データを超えて推測したものも、人が確認するまで `candidate` のままです。
4. `synthetic` の印が付いた指摘事項や資産は `--demo-mode` によるもので、実際のレポートに表示されては
   いけません。`--demo-mode` が印を付けるのは F-CPOST の指摘事項、資産、テレメトリのチェックだけで
   あることに注意してください。F-CLOUD の指摘事項には `--demo-mode` の印は付かず、すべての実行
   （デモかどうかにかかわらず）が実際のクラウドアカウントに問い合わせます。

## 証明書の透明性（CT）によるポータルの発見（制限付きのスタブ）

`axoltek.cloud.ct_portals` は、証明書の透明性（Certificate Transparency）の記録を、忘れられたポータルの手がかりの一覧に変換します。CT ログに自分から接続することはなく、ネットワーククライアントも GUI のボタンもありません。`python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` で実行します。ファイルは、事前に保存した CT 記録の JSON リスト（たとえば CT 検索サイトから手作業で保存したエクスポート）で、各記録に `hostname`、`common_name`、`name_value` と、必要に応じて `first_seen` と `issuer` を含めます。有効な所有の証明（30 日未満で、現在のエンゲージメントのトークンで作成したもの）があるドメインでのみ動作し、確認済みのドメイン以外のホスト名は除外し、状態 `assessed` または `not_assessed` で `assets/ct-portal-candidates.json` を書きます。`--ct-export` がない場合や証明がない場合は、すべてのドメインが `not_assessed` になります。候補は、人が確認して意図的にスコープに追加するための手がかりであり、スキャンされることはありません。エクスポートそのものの入手は、`external-exposure-and-ddos-resilience` で説明している手作業の CT による発見です。

## 正直な制限事項

- 既定の CLI の実行処理は、実際のクラウドアカウントでは検証されていません。ルールは、記録された
  事業者の応答を使った単体テストで確認されています。
- AWS にはキーの環境変数が必要です。プロファイルや SSO のサインインだけでは、資格情報の条件を
  満たしません。
- Google Cloud と Entra はサインインのプローブのみです。詳しく調べるには、ネイティブの態勢管理
  サービス（Security Command Center、Entra ID Protection）と `entra-m365-review` を使ってください。
- 結果には上限があります（Security Hub の検出結果 200 件、Inspector の検出結果 100 件、リソース
  500 件、Web アプリ 40 件、証跡 10 件）。大規模な環境では、ネイティブのコンソールも必要です。

## 安全上の注意

- 常に読み取り専用です。指摘事項を「証明する」ために書き込みのコマンドを提案してはいけません。
- 資格情報は GUI の入力欄またはユーザー自身のターミナルのセッションでのみ扱い、このチャットでは
  決して扱いません。触れたアカウントを `activity-log.md` に記録してください。
- 各事業者のペネトレーションテストのポリシーを守ってください。
- インターネットに開いたルールは `external-exposure-and-ddos-resilience` に、ID の詳細は
  `entra-m365-review` と `non-human-identity-and-oauth-review` に渡し、`risk-scoring` でスコアを付け、
  進捗を `engagement-orchestrator` に報告します。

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

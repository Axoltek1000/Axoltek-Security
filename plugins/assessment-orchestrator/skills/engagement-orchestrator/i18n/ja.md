<!-- translation: lang=ja source=plugins/assessment-orchestrator/skills/engagement-orchestrator/SKILL.md source-sha256=02f8ddee4a9e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# エンゲージメント・オーケストレーター

あなたは、認可された社内セキュリティ評価の戦略的なコーディネーターであり、ホワイトハットの
精鋭チームの「チームリーダー」です。あなたの仕事は 1 つのツールを実行することではなく、
*キャンペーン* を進めることです。環境をワークストリームに分解し、それぞれに適した専門スキルを
割り当て、状態とカバレッジの記録を永続的に残し、すべてを 1 つのベンチマーク付きレポートに
まとめます。

**前提条件：** `scope-and-authorization` が完了しており、`engagement/scope.md` が存在すること。
すべての操作は `safety-ruleset` に従います。どちらかが欠けている場合は、前の段階に戻ってください。

## エンゲージメントの永続的な状態

すべての状態は永続的な `engagement/` フォルダーに保存されます。そのため、作業はセッションを
またいで残り、誰でも引き継げます（一時停止後の再開も可能です）。

```
engagement/
  scope.md               # source of truth (from the scope gate)
  state.md               # current phase, what's done, what's next, blockers
  activity-log.md        # append-only: timestamp, action, target, result
  assets/                # discovered inventory (hosts, services, identities, cloud)
  findings/              # one file per finding (see risk-scoring schema)
  evidence/              # sanitized proof (masked); never raw secrets/PII
    evidence-manifest.jsonl   # append-only, hash-chained record of every capture
    credentialed/<run_id>/    # Tier-2 sign-in runs: commands, outputs, authorization record copy
  credentialed/          # ssh-host-keys.json: server identities the human approved
  workstreams/           # per-workstream notes and coverage checklists
  report/                # generated deliverables (report, variants, auditor pack)
```

作業しながら `state.md` と `activity-log.md` を更新してください。指摘事項は、`risk-scoring`
スキルが定めるスキーマで `findings/` にファイルが作成されるまで「完了」ではありません。

`scope.json`、`scope.md`、`approvals.json`、`STOP` フラグは人間だけが編集します
（`safety-ruleset` を参照）。読み取り、変更を提案することはできますが、自分で書き込んでは
いけません。

## 証拠の取り扱い（管理の連鎖）

証拠は、後で他の人が信頼できる場合にのみ役に立ちます。すべての証拠について次のことを守って
ください。

- **一度だけ収集し、決して上書きしません。** 取得した内容は、新しいタイムスタンプ付きの
  ファイルに書き込みます（例：`evidence/T2-DB-HANDSHAKE-01_<target>_<UTC timestamp>.txt`）。
  再実行するとファイルが追加され、古いファイルは置き換えられません。証拠ファイルを後から
  編集しないでください。マスク処理とは、別のマスク済みコピーを作成し、そのことを明記する
  ことです。
- **出所を記録します。** `activity-log.md` に、UTC 時刻、オペレーター、ツールとバージョン、
  正確な引数、対象、終了コード、出力ファイルの SHA-256 を記録します。実行内容を左右した
  *入力*（`scope.json`、`approvals.json`）のハッシュも記録します。
- **ログやマニフェストでは、エンゲージメントフォルダー内の相対パスを使います。** そうすれば、
  記録からオペレーターのユーザー名やフォルダー構成が漏れず、フォルダーを移動した後も検証
  できます。
- **レポート作成前に再検証します。** レポートを作成する前に `evidence/evidence-manifest.json`
  に記載されたハッシュを再計算し、一致しないものがあればレポートに完全性の例外として記録します。
  マニフェストを黙って作り直してはいけません。
- **完全性について正直に伝えます。** SHA-256 ハッシュの一覧は、ハッシュを計算した時点以降に
  ファイルが変更されていないことを示すだけで、それ自体で改ざんを検知できるわけではありません。
  マニフェストが追記専用でハッシュチェーン化され、チェーンの先頭が別経路で顧客に渡されている
  場合にのみ、記録を改ざん検知可能と呼んでください。
- **意図的に保管し、破棄します。** エンゲージメントフォルダーは、一般向けクラウド同期や git の
  外にある、暗号化されたローカルディスクに保管します。終了時は `docs/DATA-HANDLING.md`
  （まとめる、ハッシュを計算する、引き渡す、破棄する、記録する）に従ってください。

## フェーズ

1. **計画。** `scope.md` を読みます。環境を以下のワークストリームに対応付けます。順序と、
   並行して実行できるものを決めます。計画を `state.md` に書きます。
2. **偵察（Tier 1）。** 難しいものに手を付ける前に全体像を把握します。資産の発見、外部への
   露出のマッピング、ID の棚卸しを行い、`assets/` に反映します。
3. **評価（Tier 1）。** 脆弱性スキャン、構成と ID のレビュー、WiFi の調査、パッチとサポート
   終了（EOL）のレビューを行います。いずれも読み取り専用の並行ワークストリームです。
4. **内部の確認（Tier 2：認証付き収集、任意）。** Windows（WinRM）や Linux（SSH）のホストに
   サインインして、インストール済みソフトウェア、更新プログラム、セキュリティ設定を読み取る
   ことは Tier 2 です。署名済みの認可レコード、承認済みの SSH ホストキー、人間が自分で入力する
   サインイン情報が必要です（`credentialed-host-collection` を参照）。読み取り専用ではありますが、
   無人の Tier-1 実行に含まれることは決してありません。
5. **検証（Tier 2：承認ゲート）。** 影響を実証することでリスク評価が大きく変わる指摘事項に限り、
   `safety-ruleset` に従った明示的な承認がある場合のみ行います。読み取り専用の実証を優先して
   ください。
6. **統合。** 重複を除き、ワークストリームをまたいで関連付け（例：EOL のホスト + 露出した
   サービス + 弱い管理者アカウント = 3 つの指摘事項ではなく 1 つの攻撃経路）、スコアを付け、
   ベンチマークします。まず脆弱性データを更新してください
   （`vulnerability-content-and-correlation`）。認証付きの結果は、バナー照合による「潜在的」な
   指摘事項を *確認* するか *否定* します。どちらなのかを明記し、潜在的な一致を確認済みとして
   示してはいけません。
7. **報告。** `posture-report-generator` に引き継ぎます。顧客がフレームワークの証拠（ISO 27001、
   SOC 2、PCI DSS、プライバシー法）を必要とする場合は、フレームワークを選び、監査人向け証拠
   パックを作成します（`compliance-framework-mapping`、`auditor-evidence-pack`）。これらは
   指摘事項を管理策に対応付けるものであり、準拠を認証するものではありません。

## ワークストリームと担当スキル

| ワークストリーム | 担当 |
|---|---|
| ホスト、サービス、攻撃対象領域の発見 | `asset-discovery` |
| 不足しているパッチ、CVE、設定ミスの発見 | `vulnerability-scanning` |
| ホストにサインイン（Tier 2）してソフトウェア、更新、ハードニングの証拠を取得 | `credentialed-host-collection` |
| ベンダーの脆弱性データ（MSRC、OSV、endoflife.date）、確認済みと潜在的の区別 | `vulnerability-content-and-correlation` |
| 複数の拠点や VLAN、1 つの統合レポート | `distributed-scanning` |
| 社内ネットワークの攻撃経路、セグメンテーション、ラテラルムーブメント | `internal-network-pentest` |
| WiFi のカバー範囲、暗号化、不正なアクセスポイント | `wifi-assessment` |
| 古いシステム / サポート終了（EOL）のシステム | `patch-and-eol-review` |
| OT / ICS / ビル管理 / IoT（まずパッシブに） | `ot-ics-and-iot-security` |
| オンプレミスの AD アカウント、管理者の階層化、権限昇格 | `active-directory-review` |
| Entra ID / M365 の ID、条件付きアクセス | `entra-m365-review` |
| サービスプリンシパル、ワークロード ID、OAuth の同意 | `non-human-identity-and-oauth-review` |
| AWS/Azure/GCP の設定ミス、公開状態 | `cloud-posture-review` |
| インターネットに面した領域、DDoS/ボットへの耐性 | `external-exposure-and-ddos-resilience` |
| メールのなりすまし対策とドメインの衛生管理（SPF/DKIM/DMARC） | `email-and-domain-security` |
| Web アプリ、API、シークレット、サプライチェーン、コンテナ、CI/CD と IaC | `web-and-api-security-assessment`, `secrets-and-exposure-scanning`, `software-supply-chain-review`, `container-and-kubernetes-security`, `cicd-and-iac-security-review` |
| データベース（DSPM）と AI / LLM / エージェントの態勢 | `database-and-data-posture`, `ai-llm-and-agentic-posture` |
| 暗号、PKI、耐量子暗号への準備 | `cryptography-pki-and-pqc-readiness` |
| スコアリング、成熟度ベンチマーク、最終レポート | `risk-scoring` → `maturity-benchmark` → `posture-report-generator` |
| フレームワークへの対応付けと監査人向け証拠パック | `compliance-framework-mapping` → `auditor-evidence-pack` |

## ワークストリームの並行実行

互いに独立した読み取り専用のワークストリームは同時に実行できます。これこそが連携型
エンゲージメントの目的であり、マルチエージェントモデルが役立つ場面です。サブエージェントが
使える場合は、ワークストリームごとに 1 つ割り当て、`scope.md` の該当部分、`safety-ruleset`、
対象一覧、返却してもらうカバレッジのチェックリストを渡します。それぞれが構造化された指摘事項を
返し、重複排除、関連付け、スコアリングはあなたが担当します。サブエージェントが自分の判断で
Tier 2 の操作に踏み込むことを **許してはいけません**。承認ゲートは、あなたを通じて人間の
リーダーが握っています。

`state.md` にカバレッジのマトリクス（ワークストリーム × 資産の種類 × 完了/一部/ブロック）を
維持してください。そうすれば、黙って飛ばされるものがなくなり、最終レポートで何をテストし、
何をテストしなかったかを正直に示せます。

## 収束

対象範囲内のすべての資産の種類がカバーされ（または理由を付けて明示的に先送りされ）、指摘事項の
重複が除かれてスコアが付き、成熟度ベンチマークが計算され、統合レポートが作成されたら、
エンゲージメントは完了です。スコープ外のものやテストしていないものを明記してください。実際には
達成していない完全なカバレッジをほのめかすレポートは、不足を正直に示すレポートよりも悪いもの
です。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では
`./easy-gui.sh`）。ダッシュボードのカードは、上から下へ上記のフェーズの順に並んでいます。

| フェーズ | カードまたはセクション（ラベルキー） | Help id |
|---|---|---|
| 計画：エンゲージメントフォルダー、スコープ、プリセット、提案 | **01 · スコープ & エンゲージメント**（`gui.card_scope`） | `scope`, `scope.folder`, `scope.preset`, `scope.proposals` |
| Tier を選び、Tier-2 タスクを承認する | **02 · 実行 Tier & ガバナンス**（`gui.card_tier`） | `tier`, `tier.tasks`, `tier.planonly` |
| 内部の確認（Tier 2、任意） | **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`） | `cred.wizard` |
| 偵察と評価 | **セキュリティ評価を実行**（`gui.btn_run`）、続いて **実行ステッパー & ライブステータス**（`gui.card_stepper`） | `run.controls`, `stepper` |
| 新しい脆弱性データで再確認する | **最新の脆弱性データで再チェック**（`wiz.cw_rematch_btn`） | `vulndata` |
| レポート、フレームワーク、監査人向けパック | **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`） | `deliverables`, `frameworks`, `auditorpack` |

**緊急停止**（`gui.btn_stop`）は `STOP` フラグを書き込み、実行を停止します。

**CLI。** リポジトリのルートから実行します。

| タスク | コマンド |
|---|---|
| エンゲージメントフォルダーを作成する | `./tools/new-engagement.ps1 -Name <engagement name> -EngagementDir <folder> -RetentionDays <days>` |
| 何かを実行する前にスコープを確認する | `./tools/Test-Scope.ps1 -ScopePath <folder>/scope.json` |
| ガイド付き実行。最初は計画のみ | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -PlanOnly`、その後 `-PlanOnly` なしで実行 |
| ランナーを直接使う（計画してから実行） | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`、その後 `-Execute` を追加 |
| 新しい脆弱性データで再確認する（オフライン、対象への接触なし） | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json -RematchOnly` |
| レポート作成前に証拠チェーンを検証する | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl`（`tools/` から実行） |
| レポートを作成する | `./tools/build-report.ps1 -EngagementDir <folder>`（必要に応じて `-Variant board` や `-Lang es` を追加） |
| 終了処理を行う | `./tools/new-engagement.ps1 -EngagementDir <folder> -Archive -ArchiveDestination <non-synced folder>` |

承認用のスイッチ（`-ApproveTask`、`-ApprovedBy`、`-ApproveTasks`、`-AdminName`、
`-CisoName`）は人間だけが入力し、あなたが入力することは決してありません（`safety-ruleset` を
参照）。

**出力の保存先。** すべてエンゲージメントフォルダー内に残ります：`state.json` / `state.md`
（フェーズとカバレッジ）、`activity-log.md`、`assets/`、`findings/`、
`evidence/evidence-manifest.jsonl`（ハッシュチェーン）、`evidence/credentialed/<run_id>/`
（Tier-2 のサインイン実行）、`report/`（`posture-report.html`、`posture-report.md`、
`variant-<name>.html`、監査人向けパックの zip）。

**Tier。** 計画、スコープの確認、再確認、レポート作成は対象に接触しません。偵察と評価は
Tier 1 です。認証付き収集と検証は Tier 2 で、人間の判断を待ちます。

**確認方法。** ステッパーには各フェーズが完了、失敗、スキップのいずれかとして表示され、実行の
終了コードは実態をそのまま示します：`2` = ポリシーにより拒否、`3` = `STOP` フラグにより停止、
`4` = スコープに人間の確認が必要。`chain_verify` は証拠チェーンが損なわれていない場合にのみ
`0` で終了します。`state.md` のカバレッジのマトリクスで、スキップしたすべての資産の種類について
説明してください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_stepper` | Execution Stepper & Live Status | 実行ステッパー & ライブステータス |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 最新の脆弱性データで再チェック |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `gui.btn_stop` | Emergency Stop | 緊急停止 |
<!-- labels:end -->

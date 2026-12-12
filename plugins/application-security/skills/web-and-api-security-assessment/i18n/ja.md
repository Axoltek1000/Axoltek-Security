<!-- translation: lang=ja source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Web と API のセキュリティ評価

Web アプリと API は、組織の中で最も露出した攻撃対象領域です。データや地理空間情報を扱う組織に
とっては API *こそが* 製品であり、大量のデータを扱うエンドポイント、地図/タイルのサービス、連携の
フィードは、どの画面よりも大きなリスクを抱えています。このスキルは、所有するアプリケーションと
サービスを、攻撃者が実際に使う種類の弱点についてテストし、見つかった不備をそれぞれ対処に引き継ぎ
ます。これは認可された内部のテストであり、無差別なハッキングではありません。

**前提条件：** スコープの確認が完了し、スコープ内のアプリ/API とその環境（本番と同じ構成のテスト/
ステージング環境が望ましい）が `engagement/scope.md` に記載され、`safety-ruleset` のもとで作業して
いること。パッシブなレビュー、スパイダリング、TLS の調査、安全モードの DAST は Tier 1 です。稼働中の
アプリに対する能動的なファジング/インジェクションは Tier 2（人による承認）です。破壊的でない、
読み取り専用の証明を優先し、破壊的なペイロードは決して送信せず、データを持ち出してはいけません。
サービス妨害と破壊的な操作は、どの Tier でも禁止されています。

## 評価を設計する

1. **まず全体を把握します。** OWASP WSTG に従い、エンドポイント、メソッド、パラメーター、認証の流れ、
   ロールを列挙します。API については OpenAPI/Swagger の仕様と GraphQL のスキーマを取得します。
   テストされていないエンドポイントこそが侵害されます。
2. **認証ありと認証なしの両方をテストします。** 認証なしで匿名の攻撃者が何に到達できるかを確認し、
   次にロールごとの最小権限のテスト用アカウントで認証して、アクセス制御の欠陥（権限の低いユーザーが
   権限の高いデータに到達できる）を明らかにします。
3. **Top 10 を網羅します。** OWASP Top 10：インジェクション、アクセス制御の不備、セキュリティの設定
   ミス、SSRF、暗号の失敗。OWASP API Security Top 10：特に BOLA（オブジェクトレベルの認可の不備。
   オブジェクトの ID を入れ替えて、別のテナントの記録が返されるかを確認）、認証の不備、オブジェクトの
   プロパティレベルの認可の不備。
4. **TLS とビジネスロジックを確認します。** TLS のバージョン、暗号スイート、証明書チェーン、HSTS を
   検証します。そのうえで、ツールが見逃すロジックの欠陥をテストします：ワークフローの迂回、
   マスアサインメント、データのエクスポート用エンドポイントでのレート制限とクォータの悪用。

## ツール（チームで実行、例示）

OWASP ZAP（スパイダー + 安全モードの能動的スキャン）、Nikto（サーバーの設定ミス）、nuclei
（テンプレートによるチェック）、testssl.sh（TLS の状態）。Burp Suite は商用製品なので、頼る前に
ライセンスを確認してください。レポートのために、ツール + バージョン + ルールセット/テンプレートの
日付を記録します。ノイズを除いてください。スキャナーの出力は手がかりの一覧であり、指摘事項では
ありません。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（エンドポイント/
ホストはマスクする）、証拠（機密データをマスクしたリクエスト/レスポンスの抜粋と、あなたの検証
メモ）、ビジネスへの影響、対処（具体的な管理策：パラメーター化クエリ、オブジェクトレベルの認可の
チェック、ヘッダー/設定の変更）、フレームワークの参照（OWASP Top 10 と API Security Top 10 の ID、
OWASP WSTG のテスト ID、CIS Controls v8（16 Application Software Security）、NZISM、NIST CSF 2.0）。
根本原因で重複を除き、未検証の検出は確認するまで `candidate`（もっともらしい）とします。

## 安全上の注意

- 能動的なインジェクション/ファジングは Tier 2 です。承認を待ち、テスト/ステージング環境を優先し、
  読み取り専用で証明してください（記録を 1 件取得するだけで、テーブルを変更したり丸ごと取り出したり
  しない）。
- 破壊的なペイロード（DROP、大量の DELETE、実際の利用者に対する格納型 XSS）は決して送信せず、
  指摘事項を示すためにデータを持ち出してはいけません（禁止）。
- 性能の低下に注意し、アプリの負荷が高くなったら速度を落としてください。すべてのテストの
  セッションを `activity-log.md` に記録します。
- スコープは `asset-discovery` から取得し、インフラの問題は `vulnerability-scanning` と連携し、
  `risk-scoring` でスコアを付け、`engagement-orchestrator` に報告し、ツールは `tool-installer` で
  インストールします。

## Axoltek で実行する

**Tier：** 組み込みの Web のチェックは、Web または TLS のポートで応答するスコープ内のすべてのホストに
対する nuclei の露出スキャンです。既定では Tier 1 で自動的に実行され、ガードが常に `dos`、
`intrusive`、`fuzz`、`brute` のテンプレートのタグを除外し、エクスプロイトのペイロードを送信する
テンプレートを拒否します。代わりに、ランナーでこれを Tier 2 としてキューに入れることもできます
（`tools/runner/run-engagement.ps1` に `-NucleiTier 2`）。その場合、ホストごとに 1 つの
`T2-NUCLEI-<host>` タスクになり、人が承認した後にのみ実行されます。`T2-APPSEC-SCAN-01` は Tier 2 の
集計タスクで、nuclei が見つけたものを数えます。ZAP、Nikto、認証付きのテストは実行しません。
認証付きの DAST、ビジネスロジックのテスト、BOLA/IDOR のチェックは **手法の説明のみ** で、Axoltek には
それらの組み込みの自動化はありません。

**GUI での手順：** カード「01 · スコープ & エンゲージメント」（`gui.card_scope`、help id `scope`）を
入力し、「セキュリティ評価を実行」（`gui.btn_run`、help id `run.controls`）を押します。Tier 1 の Web
スキャンは通常の評価の一部として実行されます。Tier 2 の集計タスクの場合：カード「02 · 実行 Tier &
ガバナンス」（ラベルキー `gui.card_tier`、help id `tier`）で「管理された能動的検証」
（`gui.tier2_desc`）を選び、「承認する Tier-2 タスク（デフォルトでは何も承認されません）」
（`gui.legend_t2`、help id `tier.tasks`）の下で `T2-APPSEC-SCAN-01` にチェックを入れます。
「セキュリティ評価を実行」（`gui.btn_run`、help id `run.controls`）を押します。

**CLI：** `tools/easy-run.ps1` で同じ評価を実行します。Tier 2 の場合は
`-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"` を追加します。
TLS の状態はガードを通じてチェックできます（Tier 1）：
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`。
`--phone-out` を追加すると Tier 2 になります（第三者の CRL/OCSP サーバーに接続するため）。
`-ToolArgs --phone-out` には `-Tier 2 -TaskId <task id>` と、`<engagement>/approvals.json` にある
そのタスクの承認が必要です。これらがないと、ガードは実行を拒否します。公開（インターネットに面した）
対象には、先に所有の記録が必要です（`tools/Test-Ownership.ps1`）。

**結果の保存先：** nuclei の出力は `evidence/nuclei_<host>.jsonl`、testssl.sh の JSON は
`evidence/defensive/testssl.sh/`、Tier 2 の結果は `assets/tier23-validation-results.json`、指摘事項は
`findings/`、レポートは `report/posture-report.html` です。証拠を追加した後は、指摘事項とレポートを
作り直してください：`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`、次に
`tools/build-report.ps1 -EngagementDir <engagement>`。

**ガードで実行したツールの結果について（既知の制限）。** ガードは各ツールの JSON を
`evidence/defensive/<tool>/` に保存しますが、`tools/ConvertTo-Findings.ps1` は現在、`evidence/` の
直下にあり、かつファイル名にツール名を含むツールの JSON だけを読み取ります（例：
`evidence/gitleaks-repo.json`、`evidence/trivy-image.json`、`evidence/osv-scanner.json`、
`evidence/testssl-host.json`）。これが修正されるまでは、ファイルを 1 つ上の階層にコピーし、名前に
ツール名を残してから、指摘事項とレポートを作り直してください。これを行ったことはユーザーに伝え、
隠さないでください。移動ではなくコピーします。`evidence/defensive/<tool>/` にある元のファイルが、
マニフェストに記録された証拠のままです。コピーしたことを、その SHA-256（`Get-FileHash`）とともに
`activity-log.md` に記録してください。

**確認方法：** レポートの各 Web の指摘事項には、nuclei のテンプレートまたは testssl のチェックが記載
されています。スキャナーの検出は `candidate` として始まります。確認済みと呼ぶ前に、それぞれを手作業で
（読み取り専用のリクエストを 1 回送って）確認してください。どのホストも Web のポートを公開して
いなかった場合、レポートには Web スキャンが実行されなかったと記載されます。それは「評価されていない」
という意味であり、「安全」という意味ではありません。そのことをユーザーに伝えてください。
`T2-APPSEC-SCAN-01` の `CONTROL_VERIFIED` という結果は、どの `evidence/nuclei_*.jsonl` にも nuclei の
行が見つからなかったという意味にすぎません。nuclei が一度も実行されなかった場合も同じ結果になり、
対象だけでなくすべてのホストのファイルを数えます。ホストを検証済みと呼ぶ前に、そのホストの
`evidence/nuclei_<host>.jsonl` があることを確認してください。ない場合は、そのホストを評価されて
いないものとして報告してください。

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
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->

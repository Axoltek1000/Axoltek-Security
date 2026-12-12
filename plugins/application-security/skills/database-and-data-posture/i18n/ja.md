<!-- translation: lang=ja source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# データベースとデータのセキュリティ態勢管理（DSPM）

データベースには、企業の最も重要なデータが入っています。認証のない Redis や Elasticsearch の
ノードが 1 つ、インターネットに公開された SQL の待ち受けが 1 つ、`xp_cmdshell` が有効な権限の多すぎる
サービスアカウントが 1 つあるだけで、攻撃者はアプリケーション層の管理策を迂回し、顧客や財務の
記録を大量に直接持ち出せてしまいます。

**前提条件：** `scope-and-authorization` が完了し、`safety-ruleset` のもとで作業していること。

## Tier 1：自律実行の読み取り専用の発見と設定のレビュー
1. **ネットワークの待ち受けと露出の調査：**
   - スコープ内の VLAN とクラウドのサブネットで、到達できるデータベースのポートを特定します：
     MSSQL（`:1433`、`:1434`）、PostgreSQL（`:5432`）、MySQL/MariaDB（`:3306`）、Oracle TNS
     （`:1521`）、MongoDB（`:27017`）、Redis（`:6379`）、Memcached（`:11211`）、Elasticsearch/
     OpenSearch（`:9200/:9300`）、Cassandra（`:9042`）、CouchDB（`:5984`）、ClickHouse
     （`:8123/:9000`）。
   - 厳密に許可されたアプリケーション層のサブネットではなく、信頼できないセグメント（ゲスト/IoT の
     VLAN、一般ユーザーの端末、公開インターネット `0.0.0.0/0`）から到達できるデータベースの待ち受けを
     指摘します。
2. **保存時と通信時の暗号化：**
   - クライアントの接続で TLS 1.2/1.3 が強制されていることを確認します（`encrypt=true` /
     `sslmode=verify-full`）。
   - SQL Server の透過的データ暗号化（TDE）の状態（`sys.dm_database_encryption_keys`）、RDS/Cloud SQL
     のストレージの暗号化を確認し、データベースのバックアップファイル（`.bak`、`.sql`、`.dump`）が
     暗号化され、通常のファイル共有から分離されていることを確認します。
3. **ID、権限、危険な機能の衛生管理：**
   - アプリケーションのワークロードが、共有の `sa`、`postgres`、`root`、`admin` を使っていないかを
     監査します。
   - SQL Server では、`xp_cmdshell`、`Ole Automation Procedures`、`Ad Hoc Distributed Queries`、
     信頼されていない `CLR` アセンブリが無効になっていることを確認し、`sysadmin` ロールのメンバーと
     リンクサーバーを監査します。
   - クラウドのデータウェアハウス（Snowflake、BigQuery、Databricks、Redshift）では、人のユーザーに
     MFA が強制されていること、サービスプリンシパルにキーペア/OIDC の認証が使われていること、個人
     情報/PCI の列に行レベルのセキュリティ（RLS）/ 動的データマスキングがあることを確認します。

## Tier 2：オペレーターが承認する検証
`approvals.json` でのオペレーターの明示的な承認が必要です。
1. **認証なしと既定の資格情報のハンドシェイクのチェック：**
   - 安全な、1 回だけの読み取り専用のプロトコルのハンドシェイク（例：Redis の `INFO`、MongoDB の
     `serverStatus`、Elasticsearch のクラスターのメタデータ）を行い、認証なしのアクセスが許可されて
     いるかを確認します。テーブルの行を取り出したり、変更したり、サンプリングしたりしては決して
     いけません。

## Tier 3：厳しく制限された最終のハードニングと DAM のテレメトリのレビュー
管理者 + CISO の二重の承認、SOC への通知、変更期間が必要です。
1. **データベースのアクティビティ監視（DAM）と SIEM のアラートの検証：**
   - 指定された合成のハニーポットのテーブルに無害なカナリアのクエリを実行するか、認可された権限昇格の
     失敗（`EXECUTE AS`）を起こして、データベースの監査ログ / Defender for SQL / Guardium が、重大度の
     高いアラートをリアルタイムで SOC に転送することを確認します。

## フレームワークの参照
- **CIS Benchmarks:** CIS Microsoft SQL Server、CIS PostgreSQL、CIS MongoDB、CIS AWS/Azure/GCP
  Database Services
- **CIS Controls v8:** Control 3（Data Protection：3.3、3.6、3.10、3.11）、Control 4（Secure
  Configuration）、Control 6（Access Control Management）
- **NIST CSF 2.0:** `PR.DS-01`（保存データの保護）、`PR.DS-02`（通信データの保護）、`PR.AA-05`
  （最小権限）
- **NZISM と ASD Essential Eight:** データベースのハードニング、暗号による保護、管理者権限の制限

## Axoltek で実行する

**Tier：**
- Tier 1（自動）：通常の評価で、ネットワークの発見を通じて開いているデータベースのポートを見つけ
  ます。また、Axoltek を実行しているコンピューター上のデータベースの待ち受けを一覧にし、
  `assets/database-posture.json` に保存します。
- Tier 2 `T2-DB-HANDSHAKE-01`：スキャナーから、対象のポート 1433、5432、6379 が応答するかを確認
  します。ログインはしません。
- Tier 2 `T2-DB-RUNTIME-PRIV-01`：危険な実行時の権限（FILE/SUPER と `secure_file_priv`、
  `xp_cmdshell`、CLR、`sysadmin`、スーパーユーザー、`pg_execute_server_program`、CREATE ANY
  DIRECTORY）の **認証付き** の読み取り専用のレビューです。インストール済みの `mysql`、`sqlcmd`、
  `psql`、`sqlplus` のクライアントを通じて、SELECT と SHOW のクエリだけを実行します。
- `T3-DB-CANARY-01`（Tier 3）は `deception/` にハニートークンを計画するだけで、オペレーターが SOC の
  結果を記録するまで `NOT_EXECUTED` のままです。

TDE、データウェアハウスの MFA、行レベルのセキュリティのチェックは **手法の説明のみ** です。

**資格情報（Tier 2）：** データベースの所有者が読み取り専用のアカウントを用意します。各接続を
`<engagement>/dbpriv/connections.json` に記述します（`name`、`engine` = mysql/mssql/postgres/oracle、
`host`、`port`、`user`、`passwordEnv`、任意で `appUsers`）。このファイルには環境変数の **名前** だけを
書き、パスワードは決して書きません。オペレーターは実行を始める前に、自分のターミナルでその変数を
設定します。パスワードがシェルの履歴に残らないよう、次のように入力します：
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`。
変数はそのターミナルを閉じると消去されます。パスワードをスクリプトや PowerShell のプロファイルに
書いてはいけません。このチャットでパスワードを入力したり共有したりするようユーザーに求めては
いけません。また、ファイルやコマンドラインに書いてもいけません。Axoltek はパスワードをクライアントの
環境変数（sqlplus の場合は標準入力）でクライアントに渡し、保存される出力からは削除します。

**GUI での手順：** カード「02 · 実行 Tier & ガバナンス」（ラベルキー `gui.card_tier`、help id
`tier`）で「管理された能動的検証」（`gui.tier2_desc`）を選び、「承認する Tier-2 タスク（デフォルト
では何も承認されません）」（`gui.legend_t2`、help id `tier.tasks`）の下で `T2-DB-HANDSHAKE-01`
と/または `T2-DB-RUNTIME-PRIV-01` にチェックを入れます。「セキュリティ評価を実行」（`gui.btn_run`、
help id `run.controls`）を押します。パスワードの環境変数は、GUI を起動するターミナル
（`tools/easy-run.ps1 -Gui`）で設定しておく必要があります。

**CLI：** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`。
補助コマンド（`tools` フォルダーから実行）：
- `python -m axoltek.dbpriv queries --engine postgres --sql` は、実行される読み取り専用のクエリを
  正確に表示するため、データベースの所有者が事前に確認できます。
- `python -m axoltek.dbpriv plan --engagement <engagement>` は `connections.json` をチェックし、各
  クライアントがどのように呼び出されるかを、接続せずに表示します。
- `python -m axoltek.dbpriv report --engagement <engagement>` は、保存された生の出力を再度スコア
  付けします。

**結果の保存先：** クライアントの生の出力と状態ファイルは `dbpriv/raw/`、スコア付けされたレビューは
`findings/db-runtime-privileges.json`、Tier 2/3 の記録は `assets/tier23-validation-results.json`、
レポートは `report/posture-report.html` です。

**確認方法：** 各権限のチェックは `pass`、`fail`、`not_assessed` のいずれかです。
`dbpriv/raw/*.status` に `client_missing` や `password_env_missing` などの状態がある `NOT_EXECUTED`
のタスクは、そのデータベースが **評価されていない** ことを意味します。どのデータベースがなぜ評価
されていないかをユーザーに伝えてください。`T2-DB-HANDSHAKE-01` で開いているポートが示すのは、
ポートに到達できるということであり、パスワードなしでログインできるということではありません。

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 管理された能動的検証 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 タスクの承認 |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->

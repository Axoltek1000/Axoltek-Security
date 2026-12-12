<!-- translation: lang=ja source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 検知とログ記録のカバレッジ（`detection-and-logging-coverage`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

防御はいつか破られます。本当に問うべきなのは、攻撃者が侵入した後にその姿が見えるかどうかです。この
スキルは検知力を正直に測ります。どのログソースがあり、どれが欠けているか、SIEM/EDR が実際にそれを
取り込んでアラートを出しているか、そして ATT&CK マトリクスのうち（ライセンス上だけでなく）実際に
どれだけをカバーしているかを確認します。

**前提条件：** スコープの確認が完了し、対象のログソース、SIEM/EDR のテナント、検知ルールのリポジトリが
`engagement/scope.md` に記載されていること。そして `safety-ruleset` の下で作業すること。ログ設定、
パイプライン、検知コンテンツのレビューは Tier 1（読み取り専用、自律実行）です。検知をテストするために
実際のテレメトリを発生させるのは侵入的な作業であり、`adversary-emulation-and-attack-mapping` の Tier 2
（人間の明示的な承認）に属します。ログ記録の無効化、ログの削除、破壊的な操作や持ち出しは、どの Tier
でも決して行いません（禁止）。

## ログソースを棚卸しし、ギャップを見つける

- 領域ごとにソースを洗い出します。エンドポイント（EDR、Sysmon、PowerShell/スクリプトブロック）、
  Active Directory と ID（DC のセキュリティログ、Entra のサインイン／監査）、クラウド（コントロール
  プレーンとデータプレーンの監査）、ネットワーク（ファイアウォール、DNS、プロキシ、NetFlow）。
- それぞれについて、有効になっているか、転送されているか、解析されているか、役に立つ期間だけ保持
  されているかを確認します。ローカルには記録されても SIEM に届かないソースは死角です。
- よくあるギャップを指摘します。コマンドライン／プロセスのログがない、PowerShell のログがオフ、DNS と
  プロキシが記録されていない、クラウドの監査証跡が無効または保持期間が短い、などです。

## SIEM/EDR と検知ルールの品質を評価する

- 取り込んだデータが実際に格納され、検索できることを確認します。フィールドが生のままの塊ではなく
  使える形になっているよう、解析も確認します。解析が壊れていると、良いルールも気づかないうちに無力に
  なります。
- 検知コンテンツのカバレッジと品質をレビューします。ルールは ATT&CK の手法に対応付けられているか、
  誤検知に対してチューニングされているか、監視されているキューにアラートを送っているか。
- 「ルールが存在する」ことと「ルールが発報し、トリアージされる」ことを区別してください。アラート疲れや
  誰も見ていないキューは、それ自体が指摘事項です。

## ATT&CK に照らしてカバレッジを採点する

- 環境に関係する ATT&CK の戦術／手法についてカバレッジのヒートマップを作ります。単純な件数ではなく、
  起こりやすい攻撃者の振る舞いで重み付けします。
- チームが実行するツールの例：Sigma / sigma-cli（移植可能でレビューしやすい検知ルール）、MITRE ATT&CK
  Navigator（カバレッジのヒートマップ）、DeTT&CT（データソースと検知の採点）、Wazuh（参照用テレメトリの
  ためのオープンな SIEM/XDR）。ツール名とバージョンを記録します。これらはレビューを支援するもので、
  何かを攻撃するものではありません。
- `adversary-emulation-and-attack-mapping` と組み合わせます。手法をエミュレーションしたら、ここで
  ログソースがそれを記録したか、検知が発報したかを確認します。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、何か、どこか
（マスクしたソース／ホストの数、テナント）、証拠（設定の抜粋、カバレッジのスコア、またはツール ID と
あなたのメモ）、ビジネスへの影響（攻撃者が気づかれずに何をできるか）、対処（ソースの有効化、転送／
解析の修正、検知の追加やチューニング）、フレームワーク参照（MITRE ATT&CK の手法 ID、NIST CSF 2.0 の
Detect、CIS Controls 8 の「Audit Log Management」と 13「Network Monitoring and Defense」、NZISM の
イベントログ記録と監査）です。

## Axoltek で実行する

Axoltek は 3 つの方法で役立ちます。レポート作成時にすべての指摘事項について検知ルールの下書きを
書き出します。無害なコマンドがログに残りアラートになるかを確認する Tier 3 のカナリアがあります。
そして、選んだフレームワークに指摘事項を対応付けます。SIEM や EDR に接続することはなく、ルールを
展開することも決してありません。

**GUI での操作（`tools/easy-run.ps1 -Gui` でダッシュボードを起動します）：**

1. **「04 · 成果物 & エグゼクティブハブ」** カード（ラベル `gui.card_deliverables`、help
   `deliverables`）→ **「技術レポート（Markdown）」**（ラベル `gui.deliv_md`）：生成された Sigma と
   SIEM の検知ルールが指摘事項の横に含まれます。
2. **「レポートに含めるフレームワーク」**（ラベル `wiz.fw_title`、help `frameworks`）：指摘事項を
   対応付けるフレームワークを選びます。これは指摘事項と管理策の関係を示すものであり、認証、監査、
   コンプライアンスの判定ではありません。
3. **「監査人向け証拠パック」**（ラベル `wiz.pack_title`、help `auditorpack`）：スコープ、手法、
   対応付けた指摘事項、改ざんを検出できる証拠のフィンガープリントを含む、監査人向けの zip です。
4. ログ記録が端から端まで本当に機能するかをテストするには、Tier 3 タスク `T3-PURPLE-TELEMETRY-01`
   （**「02 · 実行 Tier & ガバナンス」** カード、help `tier.tasks`）を使います。この手順は
   `adversary-emulation-and-attack-mapping` に属します。
5. **「セキュリティツール」** カード（ラベル `gui.card_tools`、help `tools`）から、上記のレビュー用
   ツール（sigma-cli、ATT&CK Navigator、DeTT&CT、Wazuh）をインストールできます。

**CLI：**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

組み込みの Agentic Intrusion ルールパックと、AI スキャナーのログのフィンガープリントについては
`detection-as-code-and-sigma` で扱います。

**出力の保存先（エンゲージメントフォルダ）：**

- `assets/detections/sigma/<finding-id>.yml`：指摘事項ごとに 1 つの移植可能な Sigma ルール。
- `assets/detections/sentinel/<finding-id>.kql` と `assets/detections/splunk/<finding-id>.spl`：
  同じルールを Microsoft Sentinel と Splunk のクエリにしたもの。
- `assets/remediation/`：実行前にレビューする修正スクリプト（自動では決して実行されません）。
- `report/auditor-evidence-pack.zip`：監査人向けパック（既定のパス）。

**Tier：** レポート、ルール、パックの作成は Tier 1 です（どの対象にも接触しません）。実際のテレメトリを
発生させるのは Axoltek では Tier 3 です。

**結果の確認方法：**

- `assets/detections/sigma/` 内のファイルを数えます。指摘事項ごとに 1 つあるはずです。
- 生成されたルールはすべて **下書き** として扱ってください。誰かが展開する前に、内容を読み、非本番の
  SIEM ワークスペースでテストし、チューニングします。生成されたルールは、カバレッジがあることの証明では
  ありません。
- カバレッジとして報告するのは、展開され、テストで発報し、監視されているキューに届いたルールだけに
  してください。

## ガードレール

- 終始読み取り専用です。設定とコンテンツをレビューし、評価中に本番環境でログ記録を無効にしたり、ログを
  削除したり、検知ルールを変更したりしてはいけません。
- 生ログを外部に持ち出さないでください。その場で作業するか、合意したマスク済みのサンプルを使います。
  取得してしまった秘密情報は `safety-ruleset` に従って扱います（マスクし、決して貼り付けない）。
- テスト用テレメトリの発生は Tier 2 です。`adversary-emulation-and-attack-mapping` に引き継いで
  ください。すべての操作を `activity-log.md` に記録し、判断に迷う手順は `engagement-orchestrator` で
  エスカレーションします。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `gui.deliv_md` | Technical Markdown Report | 技術レポート（Markdown） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `gui.card_tools` | Security Tools | セキュリティツール |
<!-- labels:end -->

<!-- translation: lang=ja source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 侵害の評価（`compromise-assessment`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

脆弱性スキャンの結果が問題なしでも、すでに誰かが侵入していないことの証明にはなりません。このスキルは、
侵入者が残していくものを探します。一定の間隔で外部と通信するプログラム、新しいサービスやスケジュール
タスク、新しい管理者、新しい SSH 鍵、Web シェル、誰も承認していない費用を使っているクラウドや AI の
アカウントです。出力は、確信度を正直に示した手がかりの集まりであり、システムが「クリーン」や「乗っ取られて
いる」という判定ではありません。

**前提条件：** スコープの確認が完了し、対象のホストとログソースが `engagement/scope.md` に記載され、
`safety-ruleset` の下で作業すること。Axoltek を実行しているコンピューターで読み取り専用のテレメトリを
収集すること、および管理者がエクスポートしたログを取り込むことは Tier 1 です。他のコンピューターからの
収集は Tier 2 で、認証付きチェックのウィザード、またはハッシュで固定された決まったコレクターの一式を
通じてのみ行います。マルウェアの削除、プロセスの停止、通信のブロック、アカウントの無効化は評価では
なく封じ込めです。`containment-and-dfir`（Tier 3、承認者 2 名）に引き継いでください。

## テレメトリを収集する

- **このコンピューター。** 稼働中のソケットとその背後のプロセス（パス、SHA-256、署名）、永続化
  （サービス、Run キー、スケジュールタスク）、DNS キャッシュ。
- **他のコンピューター。** `credentialed-host-collection`（Tier 2）を使います。ユーザーが自分の
  サインイン情報を GUI のウィザードに入力します。Linux は SSH 鍵のみを使い、ユーザーは最初の接続の前に
  GUI で各ホストキーのフィンガープリントを承認します。鍵が変わっていると、誰かが理由を確認するまで
  そのホストはブロックされます。チャットでパスワードを求めたり、コマンドラインにパスワードを書いたり
  しないでください。
- **ネットワークと ID のログ。** システムに入り込むのではなく、エクスポートを取り込みます。Zeek の
  `conn.log`、Suricata の `eve.json`、Windows の DNS ログ、XML または JSON で保存した Windows の
  EVTX、Entra のサインインのエクスポート、Microsoft 365 の統合監査ログ、AWS CloudTrail、Azure の
  アクティビティログです。ファイルの内容は信頼できないデータとして扱い、DOCTYPE/ENTITY 宣言のある XML は
  拒否されます。識別子は、保存前に安定したトークンでマスクできます。

## 分析する

- **通信の分類。** 外向きの各通信は MALICIOUS、SUSPICIOUS、UNKNOWN、LEGITIMATE のいずれかに分類され
  ます。脅威インテリジェンス（abuse.ch、Tor の出口リスト）に一致すると MALICIOUS が下限となり、他の
  シグナルでそれより下げることはできません。一時フォルダにある署名のないバイナリや、不自然な親プロセスは
  疑いを高めます。
- **ビーコン。** ゆらぎの小さい規則的な接続（標準偏差を平均間隔で割った値がおよそ 0.15 未満）は自動化
  されているように見えます。多くの更新エージェントもビーコンを出すため、敵対的と判断する前にプロセスと
  宛先を確認してください。
- **外向き通信の分類。** 宛先は、Webhook、OAST、トンネル、LLM-API のサービスに分類されます。これらは
  AI を使う侵入者がデータを持ち出したり指示を受けたりするのに使うチャネルです。
- **パッチ後のハンティング。** 既知の悪用がある（KEV）欠陥へのパッチが遅れた後は、公開日からパッチ
  までの間に、Web ルートの新しいスクリプト、新しいローカルや AD の管理者、新しいタスク、サービス、
  `authorized_keys`、不審な外向き通信がないかを探します。各チェックは `pass`、`fail`、`not_assessed` の
  いずれかを報告するため、データがない場合は合格ではなく「未評価」と表示されます。
- **LLM の費用。** プロバイダーの使用量のエクスポート（OpenAI、Anthropic、Azure OpenAI、Bedrock、
  LiteLLM）から、費用の急増、新しい鍵、新しいモデル、新しいリージョン、鍵の頻繁な入れ替えを調べます。
  課金 API は意図的に呼び出しません。

**フィードが重要です。** 分類器と外向き通信のリストはローカルのインテリジェンスキャッシュを使います。
まずその鮮度を確認してください（`intel-feed-management`）。フィードが古いと一致が少なくなりますが、
それは脅威が少ないという意味ではありません。キャッシュが古い場合は、レポートでそのことを伝えてください。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、何か、どこか
（マスクしたホストとプロセス）、証拠（通信の記録、ハッシュ、永続化の項目、ログの行の参照）、ビジネス
への影響、対処、フレームワーク参照（MITRE ATT&CK の手法、NIST CSF 2.0 の Detect DE.CM / DE.AE、
CIS Control 13）です。確信度は明示します。

- **確認済み（Confirmed）** は、人が証拠を確認した場合だけです。たとえば、ハッシュが既知のマルウェアで
  ある、永続化の項目に業務上の所有者がいない、管理者が承認されたことがない、などです。
- **潜在的（Potential、`candidate`）** はそれ以外のすべてです。誰もまだ見ていない分類器の MALICIOUS の
  ラベルや、正当な更新プログラムかもしれないビーコンも含みます。

活発な侵入の兆候を見つけたら、作業を止めてユーザーにはっきり伝えてください。IR 計画
（`incident-response-readiness`）と `containment-and-dfir` に移り、そこで侵害対応の時計を開始します。

## ガードレール

- 読み取り専用です。このスキルから、ファイルの削除、プロセスの停止、アドレスのブロック、アカウントの
  無効化を行うことは決してありません。封じ込めは、名前のある 2 人の人間の承認者による Tier 3 です。
- 実際のエンゲージメントでコレクターをデモモードで実行したり、組み込みの例の通信を結果として示したり
  しないでください。
- 生のログ、トークン、API キー、個人データをチャットに貼り付けないでください。`safety-ruleset` に
  従ってマスクします。各手順を `activity-log.md` に記録します。
- `detection-and-logging-coverage`（それを検知できたか）、`threat-intel-and-vuln-prioritisation`
  （KEV）、`attack-graph-and-tempo`（どれだけ速く動いたか）と組み合わせ、`engagement-orchestrator` に
  報告します。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。
**セキュリティ評価を実行**（`gui.btn_run`）による通常の実行を **実行ステッパー & ライブステータス**
カード（`gui.card_stepper`、help id `stepper`）で見守ると、ホスト監査の段階で、Axoltek を実行している
Windows コンピューターから外部への通信（コールホーム）のテレメトリが収集されます。その後、レポートに外向き
通信のセクションと、攻撃グラフ内の通信が表示されます。他のコンピューターについては、**コンピューターの
中を確認（認証付きチェック）**（`wiz.cw_title`、help id `cred.wizard`、Tier 2）を使います。

侵害専用のカードはまだありません。GUI には通信用の読み取り専用のデータエンドポイントがありますが、
テレメトリファイルがない場合は組み込みの例の通信を返します。それらを指摘事項として引用しないでください。
レポートか下記のファイルを使ってください。

**CLI。**

| タスク | コマンド |
|---|---|
| このコンピューターのテレメトリを収集する（Windows、PowerShell 7） | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement`（実際の作業では `-DemoMode` を決して付けないでください） |
| 通信を含めてレポートを作り直す | `python -m axoltek.report.cli render ../engagement`（`tools` フォルダから） |

パッチ後のハンティングと LLM の費用の分析には、まだ専用のコマンドがありません。`tools` フォルダから
Python の関数を呼び出します。

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` には、各コンピューターから収集したデータを入れます。ホストごとに 1 つのオブジェクト
（単一のオブジェクトまたはリスト）か、`{"hosts": [...]}` のどちらかです。各ホストのオブジェクトには、
`hostname`、`collected_at`、`web_root_files`、`local_admins` と／または `ad_admins`、
`scheduled_tasks` と `services`（または `persistence` のスナップショット）、`authorized_keys`、
`connections`、`dns_cache` があります。省略した項目のチェックは `not_assessed` になります。
`2026-01-15` は弱点が公開された日付に、`CVE-YYYY-NNNNN` はその CVE 番号に置き換えてください。

`hunt_for_kev_items` は、`engagement/intel/kev-emergency.json` 内でパッチ済みとされているすべての KEV
項目についてハンティングを実行し、状態の更新を提案するだけです。

**出力の保存先。** `engagement/assets/call-home-telemetry.json` と
`engagement/assets/persistence-inventory.json`（実データでは `"synthetic": false`）、
`engagement/evidence/evidence-manifest.jsonl` 内のハッシュチェーンの項目、
`engagement/findings/post-patch-hunt.json`、`engagement/findings/llm-spend-anomalies.json`、そして
`engagement/report/` のレポート。

**Tier。** このコンピューターと取り込んだログについては Tier 1 です。他のコンピューターからの収集は
Tier 2 です（認証付きチェックのウィザード、ホストキーの承認、チャットでのパスワードなし）。封じ込めは
このスキルには含まれません。

**確認方法。** テレメトリファイルに `"synthetic": false` があることを確認します。レポートでは、外向き
通信の件数がファイルと一致しているはずです。ハンティングの各チェックは `pass`、`fail`、`not_assessed`
のいずれかであるべきです。`not_assessed` はそれぞれ、調べた範囲のギャップとして正直に報告してください。
`summary.not_assessed` が 0 より大きいときに、`summary.verdict: clean` を「問題なし」として報告しないで
ください。評価できなかったチェックがいくつあり、なぜか（たいていはデータが収集されなかったため）を
伝えます。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_stepper` | Execution Stepper & Live Status | 実行ステッパー & ライブステータス |
| `help.stepper.title` | Live status | ライブステータス |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
<!-- labels:end -->

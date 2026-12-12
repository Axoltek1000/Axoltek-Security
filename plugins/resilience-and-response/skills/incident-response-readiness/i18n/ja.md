<!-- translation: lang=ja source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# インシデント対応への備え（`incident-response-readiness`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

インシデントの最中は、計画が古くなっていることや、誰に連絡すればよいか誰も知らないことに気づくための
時間ではありません。このスキルは、組織がインシデントを最初から最後まで実際に処理できるか（検知し、判断
し、封じ込め、復旧し、学ぶ）を、NIST SP 800-61 のライフサイクル（準備、検知と分析、封じ込め・根絶・
復旧、インシデント後の活動）に照らして評価します。

**前提条件：** スコープの確認が完了し、対象の IR の文書、SOC/MDR の契約、ケース管理／DFIR のツールが
`engagement/scope.md` に記載され、`safety-ruleset` の下で作業すること。計画、プレイブック、契約、演習の
記録のレビューは Tier 1（読み取り専用、自律実行）です。本番環境での実際の脅威ハンティングや DFIR の
収集は侵入的な作業で、ブルーチームと調整し、Tier 2（人間の明示的な承認）に属します。管理策の無効化、
証拠の破棄、実際のインシデントや破壊的な操作を模擬するものは一切行いません（どの Tier でも禁止）。

## 準備を評価する

- **計画とプレイブック。** IR 計画が存在し、最新で（妥当な期間内にレビューされている）、シナリオ別の
  プレイブック（ランサムウェア、ビジネスメール詐欺、データ侵害、クラウドアカウントの侵害）に裏付けられて
  いることを確認します。具体的な手順を何も示していない計画は、運用可能なものではなく願望にすぎません。
- **役割とエスカレーション。** インシデントの指揮官は誰か。当番表、エスカレーションの経路、帯域外の
  連絡先、決定権限（隔離する、システムを停止する、通知する）が定められ、連絡がつくか。法務、広報、
  プライバシー、経営層への通知が組み込まれていることを確認します。NZ の侵害通知と報告の義務も含みます。
- **SOC/MDR の体制。** 監視が自社、委託、ハイブリッドのいずれか、対応時間帯、対応の SLA、そして
  プロバイダーと組織の間の引き継ぎです。プレイブックが前提とする操作を契約が認めていることを確認します。

## 検知、分析、フォレンジックへの備えを評価する

- アラートからトリアージ済みのインシデントまでの流れが機能することを確認します。そもそもインシデントを
  検知するシグナルが存在するかどうかについては、このスキルは `detection-and-logging-coverage` に頼ります。
- **フォレンジックへの備え。** 調査に必要なログソース、保持、アクセスが、インシデントの前から利用できるか。
  指摘事項が精査に耐えられるよう、文書化された健全な証拠の取り扱いと証拠管理の連鎖の手順があるか。
- チームが実行するツールの例：Velociraptor（エンドポイントの DFIR とハンティング）、TheHive と Cortex
  （ケース管理と観測値の分析。TheHive 5 は商用、Cortex は OSS であることに注意）、Wazuh（参照用
  テレメトリのためのオープンな SIEM/XDR）。ツール名とバージョンを記録します。これらはレビューと調整された
  ハンティングを支援するもので、攻撃したりインシデントを模擬したりするものではありません。

## 復旧とインシデント後の学びを評価する

- 復旧は `backup-and-ransomware-resilience` と連携します。IR 計画は、バックアップが機能すると想定する
  だけでなく、テスト済みの復元手順を示している必要があります。
- **机上演習の頻度。** 演習が定期的に行われているか、対応者だけでなく意思決定者も参加しているか、教訓が
  完了まで追跡されているか。
- インシデント後の（教訓を得る）手順が本当にあり、修正が検知、プレイブック、管理策に反映されることを確認
  します。これが、1 つのインシデントを将来のインシデントの減少につなげるループです。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、何か、どこか
（マスクしたシステム／チーム／契約の参照）、証拠（計画の抜粋、演習の記録、調整されたハンティングの
メモ。模擬インシデントの出力は決して使いません）、ビジネスへの影響（検知の遅れ、復旧の失敗、果たされない
義務）、対処、フレームワーク参照（NIST SP 800-61 のライフサイクルの段階、NIST CSF 2.0 の Respond と
Recover、CIS Control 17（Incident Response Management）、NZISM、NZ PSR）です。根本原因で重複を
まとめ、未検証の項目は `candidate`（もっともらしい）とします。

## ガードレール

- 既定はレビューです。ここで実際のインシデントを模擬したり、本物のランサムウェアを展開したり、破壊的な
  操作を行ったりするものはありません（どの Tier でも禁止）。備えは、文書、手順、調整されたレビューから
  判断します。
- 本番環境での実際のハンティングや DFIR の収集は Tier 2 で、ブルーチームと調整し、`activity-log.md` に
  記録します。取得してしまった秘密情報や個人データは `safety-ruleset` に従って扱います（マスクし、決して
  貼り付けない）。
- 検知の側面については `detection-and-logging-coverage`、復旧については
  `backup-and-ransomware-resilience` と組み合わせます。`risk-scoring` で採点し、`maturity-benchmark`
  でベンチマークし、`engagement-orchestrator` に報告します。

## Axoltek で実行する

備えのレビュー（計画、役割、SOC/MDR の契約、机上演習の記録）は **方法論のみ** です。文書を読み、指摘
事項を記録します。Axoltek は、紙の計画をテストできるものにする 4 つの補助機能を追加します。それぞれに
詳細を説明する専用のスキルがあります：`containment-and-dfir`、`compromise-assessment`、
`deception-and-canary-tokens`、`alerting-and-approved-auto-response`。

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

- **アラートと承認**（`dev28.alert_title`、help id `rf.alerting`）は、**Wi-Fi・ネットワーク・無線
  ツール** カード（`dev28.card_title`、help id `rf.v28`）内のパネルです。**更新** を押すと、アラート
  サービスが動作しているか、承認者が何人設定されているか、どの封じ込め依頼が 2 人の承認者を待っているかが
  わかります。2 人目の承認者がいないこと自体が、備えに関する指摘事項です。
- **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）：
  **レポートに含めるフレームワーク**（`wiz.fw_title`、help id `frameworks`）で NIST CSF 2.0、CIS
  Controls v8、NZISM を選んで IR の指摘事項を対応付け、計画と演習の証拠のために **監査人向け証拠パック**
  （`wiz.pack_title`、help id `auditorpack`）を作成します。対応付けにすぎず、コンプライアンスの判定では
  決してありません。

IR 専用のカードはまだありません。それ以外は下の CLI を使ってください。

**CLI。** `tools` フォルダから実行します（エンゲージメントフォルダはその隣にあります）。

| タスク | コマンド |
|---|---|
| フォレンジックへの備えのパックとログ保持のチェックリスト | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| どの封じ込めのランブックがあるか（計画はそれらを扱っているか） | `python -m axoltek.response runbooks` |
| 机上演習のための侵害通知の時計 | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| アラートは安全に設定されているか | `python -m axoltek.alerting status --engagement ../engagement` |
| アラートの監査証跡は損なわれていないか | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` には、あなたが入力する日付だけを入れます。例：`{"aware_at": "2026-01-10T09:00:00Z"}`。
タイマーの出力は「法律顧問に確認してください」と表示された計画の補助であり、法的助言ではなく、侵害が
通知対象かどうかも判断しません。各制度のテンプレートは `docs/templates/` にあります。

**出力の保存先。** `engagement/response/dfir-triage-pack.json` と `.md`（Velociraptor のアーティ
ファクトの一覧と、揮発性の高い順の収集順序）、`engagement/response/log-retention-assessment.json`
（答えるべき保持のチェック）、`engagement/findings/` のあなたの指摘事項、`engagement/report/` の
レポート。

**Tier。** 文書のレビューと、DFIR パック、ランブックの一覧、タイマーの作成は Tier 1 です。エンゲージ
メントフォルダにファイルを書くだけで、どのシステムにも触れません。本番環境での実際のハンティングや
Velociraptor の収集は Tier 2 で、ブルーチームと調整します。封じ込めの操作はすべて、名前のある 2 人の
人間の承認者による Tier 3 です（`containment-and-dfir` を参照）。SOC、EDR、SIEM のパスワードを
チャットでユーザーに求めないでください。認証付きの収集は GUI のウィザードだけを使います
（`credentialed-host-collection`）。

**確認方法。** `dfir-triage-pack.md` を開き、顧客の計画をそれに照らして順に確認します。各アーティ
ファクトを実際に収集できるか、ログ保持の回答は調査に必要な内容を満たしているか。確認できなかった保持の
チェックは、確認済みではなく `candidate` のままにします。`alerting verify` は `"ok": true` を報告する
必要があります。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | アラートと承認 |
| `help.rf.alerting.title` | Alerts and approvals | アラートと承認 |
| `dev28.card_title` | Wi-Fi, network & radio tools | Wi-Fi・ネットワーク・無線ツール |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Wi-Fi・ネットワーク・無線ツール |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->

<!-- translation: lang=ja source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# バックアップとランサムウェアへの回復力（`backup-and-ransomware-resilience`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

ランサムウェアへの回復力を正直に測る唯一の方法は、攻撃者が手を出せない複製から、十分に早く復元できる
かどうかです。このスキルは、バックアップの設計、対象範囲、そして最も重要な「復元が実際にテストされた」
という証拠をレビューして、その回復能力を評価します。一度も復元したことのないバックアップは、管理策
ではなく願望にすぎません。

**前提条件：** スコープの確認が完了し、対象のバックアップシステム、重要システムのインベントリ、復元
テストの記録が `engagement/scope.md` に記載され、`safety-ruleset` の下で作業すること。バックアップの
設定、文書、復元テストの証拠のレビューは Tier 1（読み取り専用、自律実行）です。**回復力はレビューに
よってのみ評価します。** ランサムウェアの模擬、実データの暗号化や削除、テスト用マルウェアの展開、環境に
対する破壊的なイベントの発生は、どの Tier でも禁止です。例外はありません。

## 3-2-1-1-0 に照らしてバックアップの設計を評価する

設定と文書を根拠に、設計をレビューします。

- **3 つの複製、2 種類の媒体、1 つは遠隔地** — データの複製を少なくとも 3 つ、2 種類の異なる媒体に
  持ち、1 つを遠隔地に保管します。ベンダーのパンフレットではなく、設定から確認してください。
- **1 つはオフライン／イミュータブル** — 少なくとも 1 つの複製はエアギャップまたはイミュータブル
  （WORM／オブジェクトロック）にし、ドメインへのアクセス権を持つ攻撃者でも暗号化や削除ができないように
  します。
- **復元エラー 0** — 復元がテストされ、問題なく完了していること。これが最も重要な数字であり、最も
  欠けていることが多いものです。

## 対象範囲、目標、バックアップシステム自体の保護を評価する

- **対象範囲。** バックアップに、簡単なファイルサーバーだけでなく、業務が依存する重要なシステムと
  データ（ID、主要なアプリケーション、データベース、設定、クラウドのデータ）が実際に含まれていることを
  確認します。
- **RPO/RTO と必要性。** 目標復旧時点と目標復旧時間を、業務側が示す許容範囲と比べます。1 時間も
  失えないシステムで RPO が 24 時間なら、バックアップの他の面がどれほど良くても指摘事項です。
- **バックアップシステム自体を守る。** バックアップはランサムウェアの主要な標的です。別の認証情報を
  使っているか、バックアップの基盤が保護対象と同じ AD にドメイン参加していないか、バックアップの
  コンソールに MFA があるか、ネットワークからの到達が制限されているかを確認します。攻撃者は暗号化の
  前にバックアップを削除します。

## テスト済みの復元を評価する（決定的な証拠）

- 実際に行った復元の証拠を求めます。日付、範囲、実施者、所要時間、RTO を満たしたかどうかです。単一
  ファイルの抜き取り確認より、隔離環境でのシステム全体の復旧訓練を優先します。
- テストした手順が、IR 計画で想定している内容と一致していることを確認します。これは、復旧がライフ
  サイクルの段階の 1 つである `incident-response-readiness` に直接つながります。
- チームが実施する方法の例：バックアップ製品のレポート、イミュータビリティとオブジェクトロックの設定、
  復元訓練の記録をレビューします。何かを起爆したり暗号化したりするツールはありません。回復力の結論は
  設定と証拠から導きます。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、何か、どこか
（マスクしたシステム／リポジトリの参照）、証拠（設定の抜粋、イミュータビリティの設定、復元テストの
記録。模擬攻撃の出力は決して使いません）、ビジネスへの影響（復旧できないデータ、RTO の超過、侵入者が
削除できるバックアップ）、対処、フレームワーク参照（ASD Essential Eight の「Regular Backups」（成熟度
レベル 0〜3）、NIST CSF 2.0 の Recover、CIS Control 11（Data Recovery）、NZISM、NZ PSR）です。根本
原因で重複をまとめ、未検証の項目は `candidate`（もっともらしい）とします。

## ガードレール

- ランサムウェアの模擬、実データの暗号化や削除、破壊的なイベントの発生は決して行いません（どの Tier でも
  禁止）。回復力は、設計、設定、復元テストの証拠で判断します。ここで何かを起爆することはありません。
- 終始読み取り専用です。評価中に、本番を上書きする復元を開始したり、バックアップのスケジュールや保持
  期間を変更したりしないでください。
- バックアップのデータを外部に持ち出さないでください。レポートと合意したマスク済みのサンプルから作業し、
  取得してしまった秘密情報は `safety-ruleset` に従って扱います。レビューの手順を `activity-log.md` に
  記録します。
- 復旧の段階については `incident-response-readiness` につながります。`risk-scoring` で採点し、
  `maturity-benchmark` でベンチマークし、`engagement-orchestrator` に報告します。

## Axoltek で実行する

**方法論のみで、バックアップのレビュー自体に組み込みの自動化はありません。** 現在、バックアップ製品、
イミュータビリティやオブジェクトロックの設定、復元テストの記録を読み取る Axoltek のコレクターはあり
ません。Tier 2 の認証付きチェック（`credentialed-host-collection`）は Windows と Linux のコンピューターの
更新とセキュリティの設定を読み取りますが、バックアップのジョブは調べません。このレビューは上記の手順で
手作業で行い、その後 Axoltek を使って結果を記録し、対応付け、引き渡します。

**証拠を入手する。** ユーザー自身にバックアップのコンソールを開いてもらい、ジョブ、対象範囲、
イミュータビリティ、復元訓練のレポートをファイルにエクスポートしてもらいます。バックアップのコンソールや
サービスアカウントのパスワードを共有するよう求めたり、コマンドに入力したりしないでください。レポートに
秘密情報や個人データが含まれる場合は、`engagement/evidence/` に入れる前にマスクします。

**GUI での操作。** GUI を開き（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）、
**04 · 成果物 & エグゼクティブハブ** カード（ラベルキー `gui.card_deliverables`、help id
`deliverables`）に移動します。

1. **レポートに含めるフレームワーク**（`wiz.fw_title`、help id `frameworks`）で、バックアップを扱う
   フレームワーク（例：ASD Essential Eight（Regular backups）、NIST CSF 2.0（Recover）、CIS Controls v8
   （Control 11））にチェックを入れ、**フレームワークの選択を保存**（`wiz.fw_save`）を押します。これは
   指摘事項を管理策に対応付けるものであり、認証やコンプライアンスの判定ではありません。
2. **監査人向け証拠パック**（`wiz.pack_title`、help id `auditorpack`）で **監査人向け証拠パックを作成**
   （`wiz.pack_build`）を押すと、改ざんを検出できるフィンガープリント付きで、復元テストの証拠を監査人に
   渡せます。**証拠ファイルを含める** にチェックを入れるのは、監査人が必要としていて、共有が許可されて
   いる場合だけにしてください。

**CLI。** `tools` フォルダから実行します。

| タスク | コマンド |
|---|---|
| バックアップのフレームワークを含むレポート | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| 取締役会向けまたは保険会社向けの版 | `--variant board` または `--variant insurer` を追加します（保険会社はテスト済みの復元について尋ねます） |
| 監査人向け証拠パック | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| ログ保持のチェックリスト（IR と共通） | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**出力の保存先。** 指摘事項は `engagement/findings/` に、裏付けとなるエクスポートは
`engagement/evidence/` に置きます。レポートは `engagement/report/posture-report.html`（と `.md`）に、
パックは `engagement/report/auditor-evidence-pack.zip` に、保持のチェックリストは
`engagement/response/log-retention-assessment.json` に書き出されます。

**Tier。** Tier 1：設定と文書のレビューのみです。ここで復元、暗号化、削除、攻撃の模擬を行うものは
ありません。

**確認方法。** レポートを開き、各バックアップの指摘事項が Essential Eight / CSF / CIS への対応付けと
正しい確信度（証拠を確認した復元は確認済み、復元の記録がない主張は `candidate` のまま）とともに表示されて
いることを確認します。証拠パックを開き、追加した復元テストのファイルがマニフェストに載っていることを
確認します。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.fw_save` | Save framework choice | フレームワークの選択を保存 |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
| `wiz.pack_build` | Build auditor evidence pack | 監査人向け証拠パックを作成 |
<!-- labels:end -->

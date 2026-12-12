<!-- translation: lang=ja source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 攻撃者エミュレーションと攻撃マッピング（`adversary-emulation-and-attack-mapping`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

管理策の価値は、実際の攻撃手法に対してどう動くかで決まります。このパープルチームのスキルは、既知の
攻撃者の振る舞いを、合意済みかつ非破壊的な方法でエミュレーション（模擬実行）します。これにより
ブルーチームは、テレメトリが記録され、検知が発報することを手法ごとに証明できます。また、指摘事項を
MITRE ATT&CK に対応付けることで、エンゲージメント全体で共通の言葉を使えるようにします。

**前提条件：** スコープの確認が完了し、合意済みの手法リスト、対象のホスト／セグメント、ブルーチームの
連絡先が `engagement/scope.md` に記録されていること。そして `safety-ruleset` の下で作業すること。
机上で指摘事項を ATT&CK に対応付ける作業は Tier 1 です。**エミュレーションの実行はすべて Tier 2 です。**
実行ごとに人間の明示的な承認、合意済みの手法リスト、ブルーチームへの通知が必要です。ラボまたは慎重に
スコープを定めた対象で、非破壊的な atomic テストのみを実行し、終了後に後片付けをします。ランサムウェア、
ワイパー、実データへの影響、認証情報の持ち出し、残したままの永続化は、どの Tier でも禁止です。これは
検知と対応の検証であり、決して本当の攻撃ではありません。

## エミュレーションを計画する

- マトリクス全体ではなく、脅威情報に基づくプロファイル（NZ 政府を実際に狙っているもの）から手法を
  選びます。各 ATT&CK 手法について、事前に書面で合意してください。
- 影響範囲を確認します。ラボ、または明示的にスコープを定めた非本番の対象を優先し、何かを実行する前に
  すべての手順についてロールバックと後片付けの方法を決めておきます。
- ブルーチームの担当範囲に通知します（個々のアラートを事前に知らせない「対応力のテスト」であっても、
  承認された演習が行われていることは知らせるべきです）。

## 管理された非破壊的なエミュレーションを実行する

- チームが実行するツールの例：MITRE CALDERA（オーケストレーションされ、ログが残るエミュレーション）、
  Invoke-Atomic 経由の Atomic Red Team（小さくレビューしやすい、手法ごとの atomic テスト）。ツール名と
  バージョン、実行した手法 ID を正確に記録します。
- 非破壊的な atomic テストのみを実行します。実行前に一つずつ内容を読み、データを損なうもの、サービスを
  低下させるもの、永続化を残すものはスキップしてください。
- 注意：PowerSploit などの古い攻撃用キットはアーカイブ済みで保守されていません。後片付けの仕組みを
  備えた、保守されている管理型のエミュレーションフレームワークを優先してください。
- 実行ごとに痕跡を片付け、対象がベースラインの状態に戻ったことを確認します。

## 検知を検証し、結果を対応付ける

- 手法ごとに `detection-and-logging-coverage` と連携し、ログソースがそれを記録したか、検知が発報して
  トリアージされたかを確認します。これが本来の目的です。
- エミュレーションの結果とその他すべての指摘事項を ATT&CK の戦術と手法に対応付け、ギャップを文章では
  なくカバレッジのヒートマップとして示します。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、どの手法か、
どこか（マスクしたホスト／セグメント、ATT&CK ID）、証拠（ログに残ったか、アラートが出たか、検知まで
の時間）、ビジネスへの影響、対処（テレメトリの追加、検知のチューニング、管理策の強化）、フレームワーク
参照（MITRE ATT&CK、NIST CSF 2.0 の Detect と Respond、PTES / OSSTMM の手法）です。取得してしまった
秘密情報は `safety-ruleset` に従って扱ってください。

## Axoltek で実行する

Axoltek が CALDERA や Atomic Red Team を代わりに実行することはありません。Axoltek が提供するのは、
小さな組み込みの Tier 3 検知チェック 2 つ、無害であることが明記された操作のリプレイ計画、そして
レポート内の ATT&CK に対応付けられた攻撃グラフです。Axoltek はこれらの組み込みチェックを **Tier 3**
（2 人の別々の承認者、変更チケット、ロールバック計画）として扱います。これは、このスキルがチームによる
エミュレーションに求める Tier 2 よりも厳しい条件です。

**GUI での操作（`tools/easy-run.ps1 -Gui` でダッシュボードを起動します）：**

1. **「02 · 実行 Tier & ガバナンス」** カード（ラベル `gui.card_tier`、help `tier`）で Tier 3 を
   選びます。
2. **「承認する Tier-3 タスク（デフォルトでは何も承認されません）」**（ラベル `gui.legend_t3`。両方の
   タスク一覧の help は `tier.tasks`）で、合意した項目だけにチェックを入れます。
   - `T3-PURPLE-TELEMETRY-01`：Axoltek を実行しているコンピューター上で無害な探索コマンド
     （`whoami /groups`）を実行し、ローカルのログ記録と Defender/Sysmon が動作していることを確認します。
     SOC 向けに相関 ID を表示します。
   - `T3-TELEMETRY-REPLAY-01`：リプレイの **計画** だけを書き出します。代わりに何かが実行されることは
     ありません。
3. **「Tier-3 二重承認ガバナンス & 監査記録」**（ラベル `gui.tier3_heading`、help `tier.tier3`）：
   2 人の別々の承認者、変更チケット、ロールバック計画を入力します。事前に `scope.json` の
   `tier3Governance` も手作業で編集しておく必要があります。
4. **「セキュリティツール」** カード（ラベル `gui.card_tools`、help `tools`）から MITRE CALDERA と
   Atomic Red Team をインストールできます。これらは承認済みの用途に限る旨の警告付きで提供されます。
   実行は、このスキルの Tier 2 ルールに従ってチームが行う手順のままです。
5. **「04 · 成果物 & エグゼクティブハブ」** カード（ラベル `gui.card_deliverables`、help
   `deliverables`）：HTML ダッシュボードに攻撃グラフと各指摘事項の ATT&CK ID が表示されます。

**CLI：**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

リプレイの操作は次のとおりです。`test_account`（ラベル付きのアカウント。有効期限は最長 4 時間で固定され、
グループには決して追加されません）、`dns_canary` と `owned_endpoint`（`scope.inScopeDomains` にある
組織所有の名前のみ）、`caller_identity`（最大 20 回、3 秒以上の間隔）。`verify-cleanup` の `--output`
には、計画の事後チェックが表示したテキストをそのまま入力します。そのテキストが `NOT FOUND` の場合に
限り受け付けられます。

**出力の保存先（エンゲージメントフォルダ）：**

- `replay/replay-plan-<run>.md` と `.json`：実施時間帯に手作業で実行する計画。
- `replay/replay-results.json`：操作ごとのアラート ID と後片付けのチェック結果。
- `assets/tier23-validation-results.json`：Tier 3 タスクの記録と証明。
- `assets/attack-graph.json`：レポートと一緒に作成される攻撃グラフ。
- `report/`：生成されたレポート。

**結果の確認方法（何が証明されたかを正直に伝えてください）：**

- カナリアの記録は、SOC の結果が記録されるまで `CANARY_EXECUTED_AWAITING_CONFIRMATION` のままです。
  証明が記録されて初めて `TELEMETRY_VERIFIED`（アラートが発報）または `GAP_CONFIRMED`
  （`-SiemNoAlert`）になります。ローカルのセンサーが動作していても、SIEM がアラートを出した証明には
  **なりません**。
- リプレイタスクは、運用者が実行するため、常に `NOT_EXECUTED` と記録されます。
- リプレイのたびに `overdue` を実行してください。そこに表示された実行には、削除が確認されないまま
  有効期限を過ぎたテストアカウントがあります。実施時間帯を閉じる前に片付けてください。

## ガードレール

- 実行ごとの Tier 2 承認、合意済みの手法リスト、テスト済みの後片付け計画がなければ、エミュレーションは
  行いません。承認済みリストから外れそうになったら、止めて再確認してください。
- 破壊的な手法、本物のランサムウェアやワイパー、データの持ち出し、演習後まで残る永続化は決して実行
  しません。ギャップを証明するのに実害は必要ありません。
- スコープ内の対象にとどまり、到達範囲を示すために横展開しないでください。すべての実行を
  `activity-log.md` に記録し、判断に迷う手順は `engagement-orchestrator` でエスカレーションします。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | 承認する Tier-3 タスク（デフォルトでは何も承認されません） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 二重承認ガバナンス & 監査記録 |
| `gui.card_tools` | Security Tools | セキュリティツール |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
<!-- labels:end -->

<!-- translation: lang=ja source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 封じ込めと DFIR（`containment-and-dfir`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

何かがおかしいとき、人は急いで行動し、物事を壊してしまいます。ドメインコントローラーを隔離したり、証拠を
消してしまったり、法的な期限を逃したりします。このスキルは、対応者にレビュー済みでパラメーター化された
手順、フォレンジック収集の計画、通知の期限の時計を提供し、誰が何を決めたかの記録を残します。このスキルが
行うのは準備と記録であり、手順を実行するのは人です。

**前提条件：** スコープの確認が完了し、インシデントまたは演習が `engagement/scope.md` に記載され、
`safety-ruleset` の下で作業すること。計画、トリアージパック、証拠管理の記録、タイマーの作成は Tier 1 です
（エンゲージメントフォルダ内のファイルのみ）。本番環境で Velociraptor の収集を実行するのは Tier 2 で、
ブルーチームと調整します。封じ込めの手順を実行することはすべて Tier 3 です。

## 封じ込めのランブックとそのゲート

ランブックが扱うのは次のとおりです：AD アカウントの無効化、Entra アカウントの無効化、Entra セッションの
取り消し、AWS アクセスキーの無効化、Defender、CrowdStrike、SentinelOne での端末の隔離、外向き通信の
分類のブロック。封じ込めの依頼は、**人が** 書く小さな JSON ファイルです。依頼はコード上で次のゲートと
照合されます。

1. **AI の出力で起動されることは決してありません。** 依頼の出どころは `human` または `operator` で
   なければなりません。アシスタントであるあなたは AI です。形式を説明したりサンプルを見せたりすることは
   できますが、対象、シグナル、チケット、承認を記入してファイルを保存するのはその人です。その人に
   代わって `"origin": "human"` と書いたり、承認者の名前をでっち上げたりしないでください。
2. **決して触れてはいけない資産は拒否されます**。承認の内容に関係ありません：ドメインコントローラー、
   バックアップサーバー、ハイパーバイザー、OT、そして `scope.neverTouchAssets` にあるすべてのもの。
   これらを隔離すると、攻撃者よりも大きな被害を生むことがあります。
3. **証拠：** 異なる検知器からの、少なくとも 2 つの独立したシグナル、または名前のある人による起動。
4. **Tier 3 のガバナンス：** `scope.tier3Governance` が有効で、SOC に通知済みで、実際の変更チケットが
   あること。
5. **2 人ルール：** 名前のある 2 人の別々の承認者がいて、各承認は 4 時間以内のものであること。
6. **明示的な依頼：** `--execute` がなければ、結果は常にドライランです。

すべてのゲートを通過した場合でも、Axoltek が書き出すのは SHA-256 に結び付いた実行パッケージだけです。
コマンドを実行したり API を呼び出したりすることは決してありません。送り出すのは人です。

## DFIR のトリアージと証拠管理の連鎖（チェーン・オブ・カストディ）

- トリアージパックには、OS ごとの Velociraptor のアーティファクトが、RFC 3227 の揮発性の高い順
  （ディスクより先にメモリとネットワークの状態）に一覧表示されます。運用者は自分の Velociraptor サーバーで
  それらを実行し、Axoltek は何も収集しません。アーティファクト名は Velociraptor のリファレンスに従って
  います。お使いのサーバーのバージョンと照合してください。
- ログ保持のチェックリストでは、調査に必要なログが存在するか、十分な期間保持されているか、改変できない
  ようになっているかを確認します。
- 証拠を引き渡すたびに、証拠管理のイベント（引き渡し元、引き渡し先、目的、UTC 時刻、保管場所、任意で
  SHA-256）が、ハッシュチェーンの証拠マニフェストに追記されます。

## 侵害通知の時計

ユーザーが入力した日付（`aware_at`、`suspected_at`、`believed_at`、およびすでに通知した内容）から、
Axoltek は計画用の時計を計算します。対象は、NZ Privacy Act 2020（s 114、実務上可能な限り速やかに。
社内目標の 72 時間はガイダンスとして表示）、オーストラリアの NDB 制度（30 日以内の評価、その後は実務上
可能な限り速やかに）、GDPR（監督機関へ 72 時間）です。すべての結果には「法律顧問に確認してください」と
いう表示が付きます。侵害が通知対象かどうかは判断しません。テンプレートは `docs/templates/` にあります。

## 指摘事項を記録する

準備中に見つかったギャップ（ランブックの責任者がいない、2 人目の承認者がいない、ログが保持されていない、
証拠管理の手順がない）は、`risk-scoring` のスキーマで `engagement/findings/` に記録し、NIST SP 800-61 の
段階、NIST CSF 2.0 の Respond/Recover、CIS Control 17、NZISM を参照します。手順を試して確認した
ギャップは確認済みであり、聞き取りだけに基づくものは `candidate` です。

## ガードレール

- このスキルから封じ込めの手順を実行することは決してしないでください。ユーザーが実行パッケージを求め、
  承認がその人たち自身のものである場合を除き、`--execute` を付けないでください。
- 決して触れてはいけない資産の分類には決して触れないでください。証拠を破棄したり改変したりしないで
  ください。
- EDR、SIEM、クラウド、ディレクトリのパスワードをチャットで求めないでください。承認者の名前とチケット
  番号はユーザーが入力します。
- 侵害通知の時計は計画の補助として扱い、法律顧問に確認するようユーザーに伝えてください。
- `incident-response-readiness`、`compromise-assessment`、`alerting-and-approved-auto-response`
  （同じパッケージの承認リンク）と組み合わせて使います。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。
**Wi-Fi・ネットワーク・無線ツール** カード（`dev28.card_title`、help id `rf.v28`）にある **アラートと
承認** パネル（`dev28.alert_title`、help id `rf.alerting`）に、2 人の承認者を待っている封じ込め依頼が
一覧表示されます。承認リンクは各承認者自身のスマートフォンにだけ送られ、GUI には決して表示されません。
設計上、封じ込めを開始する GUI のボタンはありません。ランブック、DFIR パック、証拠管理、タイマーには
CLI を使います。

**CLI。** `tools` フォルダから実行します（エンゲージメントフォルダはその隣にあります）。

| タスク | コマンド |
|---|---|
| ランブックとそのパラメーターを一覧表示する | `python -m axoltek.response runbooks` |
| 人が書いた依頼を確認する（ドライラン） | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| 実行パッケージを求める（すべてのゲートを通過する必要があります） | `--execute` を追加します |
| DFIR のトリアージパックを作成する | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| すでにわかっている保持の情報を追加する | `--retention retention-facts.json` を追加します |
| 証拠の引き渡しを記録する | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| 侵害通知の時計 | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

架空の値を入れた依頼のサンプルは
`tools/axoltek/tests/fixtures/respond/containment-request.sample.json` にあります。証拠管理には、実在の
名前のある人が必要です（プレースホルダーは拒否されます）。`--path` は常に、エンゲージメントフォルダ内の、
フォルダからの相対パスです（別の場所に保管している証拠には、`evidence/offsite/disk-01.e01` のように
それを示すプレースホルダーのパスを使います）。ファイルがフォルダ内にない場合は、`--sha256` を小文字の
16 進数 64 文字で指定します。終了コード 3 は依頼や証拠管理の記録が拒否されたことを意味し、JSON の出力に
理由が示されます。

**出力の保存先。** `engagement/response/runbooks/<runbook>-<time>.md`（生成された手順）、
`engagement/response/decisions/decision-<time>.json`（拒否されたかどうかにかかわらず、すべての判断）、
`engagement/response/approved/<runbook>-<time>.json`（すべてのゲートを通過した場合のみ）、
`engagement/response/dfir-triage-pack.json` と `.md`、
`engagement/response/log-retention-assessment.json`、`engagement/response/custody-log.jsonl`、そして
`engagement/evidence/evidence-manifest.jsonl` 内の証拠管理の項目。タイマーは画面に表示されるだけです。

**Tier。** 作成と記録は Tier 1 です。Velociraptor の収集の実行は Tier 2 です。封じ込めの手順の実行は
すべて、名前のある 2 人の承認者による Tier 3 です。

**確認方法。** `decision` 項目を読みます：`DRY_RUN`、`REFUSED`、`EXECUTION_PACKAGE_APPROVED` の
いずれかで、`gate_failures` と `hard_refusals` にすべての理由が一覧表示されます。決して触れてはいけない
資産に対する依頼は、必ず `REFUSED` になります。生成されたランブックを開き、誰かが使う前に事前チェック、
ロールバック、事後チェックの手順を確認してください。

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
<!-- labels:end -->

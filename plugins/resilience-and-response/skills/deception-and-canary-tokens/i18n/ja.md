<!-- translation: lang=ja source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 欺瞞とカナリアトークン（`deception-and-canary-tokens`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

正当な利用者が誰も使わないデコイ（おとり）は、最も安く、最も信頼できる警報の 1 つです。触れられたら、
何かがおかしいということです。一方でデコイは忘れられやすく、忘れられた偽の管理者アカウントは本当の
リスクになります。このスキルは、各デコイをしっかり管理します。責任者を決めて計画し、承認を得て、
アラートが出ることを確認し、期限どおりに証拠とともに撤去します。

**前提条件：** スコープの確認が完了し、デコイの設置場所が `engagement/scope.md` に記載され、
`safety-ruleset` の下で作業すること。計画、登録簿の読み取り、期限切れの確認（スイープ）は Tier 1 です
（ファイルのみ）。実際のディレクトリ、クラウドアカウント、データベース、ファイル共有にデコイを展開する
ことは環境を変更するため Tier 3 です。`scope.tier3Governance` が有効で、そのタスクについて 2 人の
署名による承認（名前のある 2 人の別々の人）が必要です。

## トークンの種類

| 種類 | 内容 | 見えるはずのアラート |
|---|---|---|
| `canary_cloud_key` | すべてを拒否する境界を持つアクセスキー（AWS または Azure） | CloudTrail やサインインログでのキーの使用 |

| `honey_spn` | 誰も使わない SPN を持つサービスアカウント | それに対する Kerberos チケットの要求（イベント 4769） |

| `decoy_tier0_account` | あらゆる種類のログオンが拒否された、特権がありそうに見える偽のアカウント | 検索やログオンの試み |

| `canary_file` | 中身は目印だけの、興味を引くファイル | 読み取りの監査イベント（Windows では 4663） |

| `canary_db_row` | 実際のテーブル内の偽のレコード | それを返すクエリ |

| `decoy_url` | どこからもリンクされていないパス | それへのリクエスト |

パラメーターは計画に入る前に厳格なパターンと照合されるため、悪意のある値で余計なコマンドを紛れ込ませる
ことはできません。公開されたホスティング上の場所（公開リポジトリ、ペーストサイト、パッケージの
インデックス）は拒否されます。

## ライフサイクル

1. **計画：** 種類、パラメーター、責任者、承認者、アラートの経路、有効期間（既定は 90 日、上限は
   180 日）。Axoltek は、人がレビューするための、展開、監視、確認、撤去、撤去の確認の手順を含む計画を
   書き出します。
2. **展開（Tier 3）：** 人が展開の手順を実行し、その後記録します。Tier 3 のガバナンスと有効な 2 人の
   署名による承認がなければ、記録は拒否されます。
3. **確認：** 計画に書かれたとおり安全にデコイを作動させ、アラートを証拠として記録します。アラートが
   出なかったデコイは、成功ではなく検知に関する指摘事項です。
4. **スイープ：** 期限を過ぎたものはすべて、目立つ警告とともに `expired` とされます。期限をその場で
   延長することはできません。期限切れのデコイを再び展開したり確認したりすることはできません。
5. **撤去：** 人が撤去の手順を実行し、その後、オブジェクトがもう存在しないことを証拠とともに確認します。

秘密情報（カナリアキーの鍵素材、ハニー SPN のパスワード）は、運用者が計画を実行するときに自分のマシンで
作成され、計画や登録簿に書き込まれることは決してありません。ユーザーにチャットへ貼り付けるよう求めないで
ください。

## 指摘事項を記録する

`engagement/findings/`（`risk-scoring` のスキーマ）に記録します。アラートが出なかったデコイ（検知の
ギャップ）、期限を過ぎても残っているデコイ、責任者のいないデコイです。フレームワーク参照：MITRE
D3FEND のデコイの手法、NIST CSF 2.0 の DE.CM、CIS Control 13。発報を確認したアラートは確認済みであり、
「SIEM が捉えるはず」は `candidate` です。

## ガードレール

- Tier 3 の承認なしにデコイを展開したり、スコープが対象としない場所に展開したりしないでください。実在の
  人のアカウントをデコイとして使わないでください。
- すべてのデコイには、期限、責任者、撤去の手順があります。確認のたびにスイープを実行してください。
- デコイが実際のアクセス権を与えてはいけません。カナリアキーにはすべてを拒否する境界を設け、デコイの
  アカウントは Tier-0 のグループポリシーによってあらゆる種類のログオンが拒否されます。
- デコイに触れられたときの自動対応は、名前のある人がオンにしない限りオフです
  （`alerting-and-approved-auto-response` を参照）。
- `detection-and-logging-coverage`（アラートは人に届くか）と `incident-response-readiness` と
  組み合わせて使います。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

- Tier 3 のカナリアのタスク（たとえば ID、クラウド、データベース、Web のカナリア）は、**02 · 実行 Tier &
  ガバナンス**（`gui.card_tier`、help id `tier.tier3`）で選びます。ここで 2 人の承認が求められます。
  そのようなタスクが実行されても、Axoltek は対応するハニートークンを計画するだけで、展開することは決して
  ありません。
- **Wi-Fi・ネットワーク・無線ツール** カード（`dev28.card_title`、help id `rf.v28`）にある **LAN
  トリップワイヤー（ネットワークのカナリア）** パネル（`dev28.trip_title`、help id `rf.tripwire`）は、
  ペアリングした Axoltek のハンドヘルドでデコイのポートを有効にします。待ち受けて、誰が接続したかを記録
  するだけです。
- **デコイに触れられたときの自動対応** は、**アラートと承認** パネル（`dev28.alert_title`、help id
  `rf.alerting`）に読み取り専用で表示されます。

登録簿のカードはまだありません。CLI を使ってください。

**CLI。** `tools` フォルダから実行します。`--engagement` はコマンドの **前** に置くことに注意してください。

| タスク | コマンド |
|---|---|
| トークンを計画する | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| 人が展開したことを記録する（Tier 3） | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| アラートが発報したことを記録する | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| 期限切れのトークンを探す | `python -m axoltek.deception --engagement ../engagement sweep` |
| 撤去を開始し、なくなったことを確認する | `... retire --id DC-XXXXXXXX --by "<name>"`、その後 `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| 登録簿を表示する | `python -m axoltek.deception --engagement ../engagement status` |
| Tier 3 タスクの背後にあるトークンを要約する | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

種類：`canary_cloud_key`、`honey_spn`、`decoy_tier0_account`、`canary_file`、`canary_db_row`、
`decoy_url`。`--params` では、JSON の中の Windows のパスのバックスラッシュを二重にする必要があります。
証拠ファイルは、あなたが書く小さな JSON オブジェクトです（何をしたか、いつか、何を見たか）。終了コード 3 は
ライフサイクルの手順が拒否されたことを意味し、理由は出力に示されます。

**出力の保存先。** `engagement/deception/deception-register.json`（すべてのトークンとその履歴）、
`engagement/deception/plans/<id>.md` と `.json`（レビュー済みの手順）、
`engagement/deception/engagement-canary.json`（エンゲージメント自身のカナリアの値）。

**Tier。** 計画、スイープ、読み取りは Tier 1 です。展開は、2 人の署名による承認のある Tier 3 です。

**確認方法。** `status` は各トークンを `planned`、`deployed`、`verified`、`verification_failed`、
`expired`、`retire_pending`、`retired` のいずれかで表示します。エンゲージメントの終了時には、すべての
トークンが `retired` になっていて、`sweep` が警告を報告しない状態でなければなりません。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.tier3.title` | Tier 3 dual approval | Tier 3 の二重承認 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN トリップワイヤー（ネットワークのカナリア） |
| `help.rf.tripwire.title` | Network tripwire | ネットワーク トリップワイヤー |
| `dev28.card_title` | Wi-Fi, network & radio tools | Wi-Fi・ネットワーク・無線ツール |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Wi-Fi・ネットワーク・無線ツール |
| `dev28.alert_title` | Alerts and approvals | アラートと承認 |
| `help.rf.alerting.title` | Alerts and approvals | アラートと承認 |
<!-- labels:end -->

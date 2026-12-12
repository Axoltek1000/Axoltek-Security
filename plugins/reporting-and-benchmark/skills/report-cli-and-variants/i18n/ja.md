<!-- translation: lang=ja source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# レポートの CLI と読み手別の版（`report-cli-and-variants`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

Axoltek の実行はすべてレポートで終わりますが、レポートが再び必要になることはよくあります。別の言語で、
別の読み手向けに、別のフレームワークで、あるいはアナリストが指摘事項を変更した後に。作り直しは、
エンゲージメントフォルダを読むだけなので、安全ですばやくできます。対象に接続することは決してないため、
Tier も新しい許可も不要です。

良いレポートが何を伝えるべきかについては `posture-report-generator` を使ってください。このスキルは
**ファイルの作り方** を扱います。

## 作成できるもの

| 出力 | 用途 | エンゲージメントフォルダ内のファイル |
|---|---|---|
| セキュリティ態勢レポート | 完全な成果物：エグゼクティブサマリー、リスク登録簿、攻撃経路、成熟度、ロードマップ、カバー範囲 | `report/posture-report.html`、`report/posture-report.md` |
| 対処プラン | 優先順位の高い順に並んだわかりやすい手順（Tier 1 はガイド付き、Tier 2 は支援付き、実行前にレビュー） | `report/remediation-report.html` |
| ファクトモデル | レポートに表示されるすべての数値を JSON で。他のツールが読み込みます | `report/report-model.json` |
| `board` 版 | 取締役向けの 1 ページ：本当に重要な少数の事項 | `report/variant-board.html` |

| `regulator` 版 | 規制当局や監査人向け。`scope.json` の `reporting.jurisdictions` と `reporting.sectors` からフレームワークを選びます | `report/variant-regulator.html` |

| `insurer` 版 | サイバー保険のよくある質問への回答 | `report/variant-insurer.html` |

| `itadmin` 版 | IT 管理者向けの、月曜日の朝の ToDo リスト | `report/variant-itadmin.html`、`report/variant-itadmin.md` |

| `auditor` 版 | 監査人向け証拠パックの HTML 表紙 | `report/variant-auditor.html` |

すべての版は同じファクトモデルから作成されるため、その数値は常に本レポートと一致します。GUI では
取締役会、規制当局／監査人、保険会社、IT 管理者の版を作成できます。`auditor` の表紙はコマンドラインで
作成します。

## 言語

レポートのテキストは `en`、`es`、`fr`、`de`、`it`、`pt`、`ja`、`ko`、`zh-Hans`、`zh-Hant` で作成
できます。見出し、ラベル、表示は、レビュー済みの文字列カタログから取られます。管理策の ID、フレーム
ワークの出典表示、コマンド、ファイル名は英語のままです。フレームワークの管理策のタイトルは、現時点では
英語のデータです（言語ごとのタイトルは管理策のデータファイルで予定されています）。そのため、翻訳された
レポートでは、翻訳された見出しの横に英語の管理策タイトルが表示されることがあります。これは想定どおりで
あることを読み手に伝えてください。

## マスキング（誰が名前を見られるか）

`scope.json` で `reporting.credentialDisclosure` が `full` に設定されていない限り、エンゲージメント中に
見つかったアカウント名、Wi-Fi のネットワーク名、ホスト名は、すべてのレポートファイルとすべての版で、
`ACCT-01`、`SSID-01`、`HOST-01` のような固定のトークンに置き換えられます。トークンの対応表は、誤って
共有されないよう `report/` の外の `assets/report-mask-map.json` に書き込まれます。これは評価者の手元に
保管してください。レポートを「読みやすくする」ためだけに `full` に切り替えないでください。それには
`posture-report-generator` で説明している承認が必要です。

## Axoltek で実行する

- **GUI：**
  - レポートは、実行（`gui.btn_run`、「セキュリティ評価を実行」、help id `run.controls`）の終わりに、
    GUI の言語メニューで選んだ言語で自動的に作成されます。
  - ファイルはカード `gui.card_deliverables`（「04 · 成果物 & エグゼクティブハブ」、help id
    `deliverables`）で開きます。
  - 読み手別の版は、「AI 攻撃者への防御」カード（`aad.title`）のセクション `aad.var_title`「読み手別の
    レポート版」（help id `aad.variants`）で作成します。`aad.var_board`、`aad.var_regulator`、
    `aad.var_insurer`、`aad.var_itadmin` にチェックを入れ、`aad.var_build` を押します。先に完成した
    レポートが必要です。
  - フレームワークのギャップビューは `wiz.fw_title`「レポートに含めるフレームワーク」（help id
    `frameworks`）で選び、その後に作り直します。
- **CLI**（PowerShell で、リポジトリのルートから、`$env:PYTHONPATH = 'tools'` を設定した後に実行）：

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode`（または `-DemoMode`）は、同梱のサンプルデータ専用です。DEMO DATA の表示が付きます。
  実際のエンゲージメントでは決して使わないでください。
- **結果の保存先：** 上の表を参照してください。ドライランは `report/posture-report.dryrun.md` と
  `.dryrun.html` だけを書き込み、本物のレポートを置き換えることはありません。指摘事項の詳細
  （タイトル、説明、修正手順）はどの言語でも英語のままで、翻訳されたレポートの冒頭付近にその旨が表示されます。
  これは想定どおりであることを読み手に伝えてください。
- **Tier：** 不要です。作り直しはエンゲージメントフォルダを読むだけです。
- **結果の確認：**
  1. コマンドは書き込んだファイルごとに 1 行を表示します。それぞれを開いてください。
  2. エグゼクティブサマリーの指摘事項の件数が、`report/report-model.json` のリスク登録簿と等しいこと。
  3. 共有用のコピーで、エンゲージメントの実際のホスト名やアカウント名を検索します。マスキングが有効
     なら、見つかるのはトークンだけのはずです。
  4. 実行でテストしなかったドメインが「未評価」となっていること。ギャップビューに「整合の目安であり、
     認証ではありません」と表示されていること。

## ルール

- 手で編集せず、作り直してください。数値が間違っている場合は、指摘事項のファイルかアナリストの状態を
  修正してから作り直します。そうすることで、ファクトモデルとすべての版がそろった状態に保たれます。
- 読み手の疑問に答える、最も短い版を共有してください。取締役会にホスト名は不要ですが、IT 管理者には
  必要です。
- どのレポートにも、ネットワークに関する機密の詳細が含まれています。レポートを git に決してコミット
  せず、ユーザーの同意がない限り、レポートの内容をクラウドサービスとのチャットに決して貼り付けないで
  ください。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `aad.title` | AI-Adversary Defence | AI 攻撃者への防御 |
| `aad.var_title` | Audience versions of the report | 読み手別のレポート版 |
| `help.aad.variants.title` | Report versions for different readers | 読み手別のレポート版 |
| `aad.var_board` | Board | 取締役会 |
| `aad.var_regulator` | Regulator / auditor | 規制当局／監査人 |
| `aad.var_insurer` | Insurer | 保険会社 |
| `aad.var_itadmin` | IT admin | IT 管理者 |
| `aad.var_build` | Build selected versions | 選択した版を作成 |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
<!-- labels:end -->

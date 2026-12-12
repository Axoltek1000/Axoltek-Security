<!-- translation: lang=ja source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# プライバシー：個人情報の棚卸し、データ主体からの請求、保持（`privacy-dsar-pii-retention`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

評価では個人情報が集まります：個人のノートパソコンの名前のようなホスト名、ユーザー名、管理者グループの
メンバー、メールアドレス、IP アドレス。NZ Privacy Act 2020 や GDPR の下では、これらは個人情報であり、
評価を行う人がそれを適切に管理しなければなりません。このスキルは、**エンゲージメントフォルダだけ** を
対象に、次の 3 つの作業を手伝います。

1. **棚卸し**：フォルダにどのような個人情報があり、どれほど機微か。
2. **データ主体からの請求**：1 人の人物の情報を見つけ、求められた場合は消去する。
3. **保持**：保持期間が終わったら生データを削除し、記録を残す。

このスキルは、組織のプライバシー法への準拠の可否を判断するものではなく、法的助言でもありません。
本人からの実際の請求については、何をいつまでに開示または消去するかを組織のプライバシー責任者が決めます
（NZ：原則として 20 営業日以内。GDPR：原則として 1 か月以内）。

## 始める前に

- どのエンゲージメントフォルダかと、ユーザーがそのデータを扱うことを許されていることを確認してください。
- ユーザーに迷いがある場合は、まず **コピー** で作業します。消去と保持の処理はファイルを変更し、元に
  戻せません。
- コマンドは件数とファイル名を表示し、個人データそのものは表示しません。生の個人情報の値をチャットに
  出力しないでください。ユーザーが、あなたに本人の識別子を一切見せたくない場合は、ユーザー自身の
  ターミナルでコマンドを実行してもらってください。

これらの作業には、まだ **GUI のパネルがありません**。コマンドラインから実行します。Python のコマンドは
`tools/` フォルダ（Python のインポートのルート）から実行するか、リポジトリのルートから
`PYTHONPATH=tools` を設定して実行します。

## 1. 個人情報の棚卸し（読み取り専用）

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| 区分 | 見つけるもの |
|---|---|
| `TIER_1_CRITICAL` | API キーとトークン、`password=` 形式の値、決済カードの番号 |

| `TIER_2_HIGH` | メールアドレス、NZ の National Health Index（NHI）形式の番号 |

| `TIER_3_OPERATIONAL` | IP アドレス、MAC アドレス |

その限界は正直に伝えてください。これはパターンの照合です。人の氏名、ユーザー名、ホスト名は **見つけ
ません**。他のコードを NHI やカード番号と取り違えることがあり、`.log` と `.tsv` のファイルは読み飛ば
します。フォルダがきれいであることの証明ではなく、出発点として使ってください。`TIER_1_CRITICAL` の
検出が 1 件でもあれば、秘密情報が平文で保存されている可能性があります。ユーザーに伝え、
`secrets-and-exposure-scanning` スキルに従ってください。

## 2. データ主体からの請求（DSAR）

**まず検索します（読み取り専用）。** その人物に言及しているファイルと、その回数を一覧にします：

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

手元にある最も正確な識別子（完全なメールアドレス、完全なユーザー名）を使ってください。検索は 3 文字
以上の、大文字と小文字を区別しないテキストの照合なので、短い語やよくある語は他の語の中でも一致します。
読むのはテキストファイル（`.md`、`.json`、`.jsonl`、`.txt`、`.html`、`.xml`、`.yml`、`.yaml`、
`.csv`、`.tsv`、`.log`）だけです。パケットキャプチャやその他のバイナリファイルは検索されないため、手で
確認する必要があります。

**消去は、確認された請求に対してだけ行います。** これはファイルをその場で変更します。ユーザーから
明確な「実行してよい」をもらい（Tier 2：データを変更します）、先に検索結果を見せてください。

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

何をするか：一致したものをすべて `[REDACTED-DSAR]` に置き換え、`assets/dsar-erasure-log.json` に受領
記録（受領 ID、時刻、運用者、理由、変更したファイル、`complete` または `partial`）を追記します。受領記録
には識別子そのものではなく、識別子の SHA-256 ハッシュが保存されます。ハッシュには固定のソルトを使う
ため、識別子をすでに知っている人なら、それが消去されたものであることを確認できます。このログも個人
データとして扱ってください。

消去の前に、ユーザーに次の点を警告してください：

- **証拠のフィンガープリントが壊れます。** 変更された証拠ファイルは、後の監査人向けパックで TAMPERED と
  表示されます。まだ必要な監査人向けパックは先に作成し、エンゲージメントのメモに消去（受領 ID）を記録
  してください。
- **制御ファイル。** 検索で `scope.json`、`approvals.json`、`activity-log.md` が見つかった場合、消去は
  許可の記録を変更し、運用者の署名（`scope.json.sig`）を無効にします。作業を止め、これらのファイルを
  どう扱いたいかをユーザーに尋ねてください。多くの場合、正しい答えは許可の記録を残し、その理由を文書化
  することです。**消去のコマンドはファイルを飛ばすことができません。検索で見つかったすべてのファイルを
  書き換えます。** 検索で `scope.json`、`scope.json.sig`、`approvals.json`、`activity-log.md` が
  見つかり、ユーザーが許可の記録を残したい場合は、消去のコマンドを **実行しないでください**。一覧にある
  他のファイルを手で（またはコピーで）伏せ字にし、その判断と変更内容をエンゲージメントのメモに記録して
  ください。
- **部分的な結果。** `status: partial` は、書き換えられなかったファイル（UTF-8／UTF-16 のテキストで
  ないもの）を一覧にします。それらは手で消去する必要があります。
- **他の場所にあるコピー。** 送付済みのレポート、監査人向けパック、終了時のアーカイブ、バックアップ、
  クラウド同期の履歴は、フォルダの外にあります。ユーザーが対応できるよう、一覧にしてください。

## 3. 保持期間の適用

保持期間は、エンゲージメントの作成時に記録されます（`tools/new-engagement.ps1 -RetentionDays <n>`、
既定は 90、`retention.json` に書き込みます）。

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` には、1 つのエンゲージメントフォルダか、エンゲージメントをまとめたフォルダを指定
できます。スクリプトには PATH 上の `uv` が必要です（プロジェクトのハッシュで固定されたランタイムで
Python を実行します）。`-Operator` とフォルダのパスにはアポストロフィを含めないでください。

適用で何が行われるか（正確に説明できるように）：

- 削除するのは、`evidence/` と `assets/` にある生のキャプチャファイルだけです：`*.pcap`、`*.cap`、
  `*.dmp`、`*.raw`、および名前に `unmasked` を含むもの。指摘事項、レポート、作業ログ、フォルダの
  その他の部分は残ります。エンゲージメント全体を削除するには、終了手続き
  （`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`。データの取り扱いガイドを参照）を
  使ってください。
- `retention-destruction-record.json` を書き込みます：削除したもの、削除できなかったファイル、そして
  残したレポート、証拠マニフェスト、スコープの SHA-256 ハッシュ。その `tombstone_signature` の
  フィールドは単なる SHA-256 のフィンガープリントで、暗号の署名では **ありません**。署名済みと説明
  しないでください。
- ファイルの削除は論理的な削除です。ごみ箱、クラウドのバージョン履歴、SSD の残存データ、バックアップ
  には、引き続きデータの取り扱いガイドにある手作業の手順が必要です。

**既知の制限（ユーザーに伝えてください）。** スクリプトは破棄期限を `scope.json`
（`retention.destroyBy`、`retention.retentionDays`、または `destroyBy`）から読みます。
`new-engagement.ps1` が書き込む場所である `retention.json` は、まだ **読みません**。`scope.json` に
日付がない場合、スクリプトは `createdAt` ／ `startDate` を使い、それもなければフォルダの最終更新時刻に
90 日を加えます。このフォルダの時刻への代替では、エンゲージメントの最上位フォルダでファイルが追加または
削除されるたびに日付が先へ延びるため、エンゲージメントがいつまでも ACTIVE のままになることがあり、
ドライランが前日より後の日付を示すことがあります。スクリプトが `retention.json` を読むようになるまでは、
`scope.json` に `"retention": {"destroyBy": "<date from retention.json>"}` を追加する（これは
`scope.json` を変更するため、運用者の署名をやり直す必要があります）か、日付を手で管理してください。
適用の前には、必ずドライランの日付を `retention.json` と比較してください。1 つのエンゲージメントの
日付を直接確認するには：

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Axoltek で実行する

**GUI での操作。** まだありません。コマンドラインのみです（上記を参照）。GUI の監査人向けパック
（`auditor-evidence-pack` スキル）は既定で証拠ファイルを含めないため、送付するものに個人データが
入らないようにできます。

**コマンドライン。** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` で保持期間のチェックを実行します。`-DryRun:$false` を付けない限りドライランで、各エンゲージメントの残り日数と削除対象のファイル数を表示するだけで、何も削除しません。このスクリプトには PowerShell 7 と `uv` が必要です（セクション 3 を参照）。

**保存先。** 棚卸しと検索は画面に表示するだけです。消去は
`<engagement>/assets/dsar-erasure-log.json`（古いログが読めない場合は、日付付きの新しいログ）に書き
込みます。保持の処理は `<engagement>/retention-destruction-record.json` に書き込みます。

**Tier。** 棚卸し、検索、保持のドライランは Tier 1（読み取り専用、ローカル）です。消去と保持の適用は
ローカルのデータを変更または削除するため、Tier 2 として扱ってください。何が変わるかを正確に示し、明確な
「実行してよい」を待ちます。どれもネットワークや対象に触れることはありません。

**結果の確認方法。** 消去の後に検索をもう一度実行します。何も見つからないはずです。適用の後は
`retention-destruction-record.json` を開き、`purge_failures` が空であることを確認します。

## ルール

- 対象はエンゲージメントのデータだけです。これらのツールで、顧客のシステム上のデータを検索、コピー、
  消去することは決してしないでください。
- チャットには件数とファイル名だけを出し、生の個人データは決して出さないでください。
- 消去と適用には、検索またはドライランの後に、明確な確認が必要です。
- 出力を法的なコンプライアンスの判断として説明することは決してしないでください。
- 書類のためのテンプレート：`docs/templates/dpia_template.md`、
  `docs/templates/gdpr_art30_record.md`、`docs/templates/nz_privacy_act_breach_procedure.md`。

詳しくは [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（セクション 2、4、5）と
[docs/LEGAL.md](../../../../../docs/LEGAL.md) を参照してください。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
<!-- labels:end -->

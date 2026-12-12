<!-- translation: lang=ja source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 監査人向け証拠パック（`auditor-evidence-pack`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

このパックは、監査人が通常求めるものをすべて 1 つの zip ファイルにまとめ、後からの変更を検知できるよう
すべてのファイルのフィンガープリント（SHA-256）を付けます。これは **改ざんを検知できる（tamper-evident）**
ものであり、「改ざん不可能」「フォレンジック的に健全」「法廷で証拠能力がある」ものではありません。
これらの言葉は決して使わないでください。

このパックは、監査人が自分の作業を計画するのを助けるものです。監査意見、認証、証明（attestation）、
SOC 2 報告書、ASV スキャン、QSA による評価、適用宣言書（Statement of Applicability）では
**ありません**。ユーザーが送付する前に、このことをはっきり伝えてください。

## 作成する前に

1. **まずレポート。** パックは `report/report-model.json` を使います。ない場合はパックがモデルを自分で
   作成しますが、先にレポートを作成すれば（`compliance-framework-mapping` スキルを参照）、何かが
   ユーザーのコンピューターから出ていく前に、ユーザーが指摘事項をレビューできます。
2. **フレームワーク。** マトリクスと準備状況のシートは、レポート用に選んだフレームワークを対象にします。
   何も選んでいない場合、パックは組織プロファイルを使うか、ISO 27001 + SOC 2 + PCI DSS + NIST CSF を
   使います。
3. **個人データ。** 監査人に証拠ファイルが本当に必要かどうかを確認してください。証拠には氏名、住所、
   アカウント名が含まれることがあります。既定では含めませんが、パックにはそのフィンガープリントが一覧
   されます。監査人がそれを必要とし、ユーザーが共有を許されている場合にだけ含めてください。
4. **署名（任意）。** 署名は、どの運用者の鍵がパックを作成したかを証明します。運用者の Ed25519 の鍵が
   必要です。パスフレーズは、ユーザーが GUI で入力するか、環境変数 `AXOLTEK_KEY_PASSPHRASE` または
   `--passphrase-stdin` を通じてコマンドラインに渡します。チャットにパスフレーズやパスワードを入力する
   ようユーザーに決して求めず、コマンドラインに直接書くことも決してしないでください。

## 中に入っているもの

| 項目 | 内容 |
|---|---|
| `README.html` / `README.md` | パックが何であり、何でないか。言語に関する注記（「英語版が参照版です」） |

| `00-pack-manifest.json` | すべてのファイルとその SHA-256 とサイズ、カタログと対応表のバージョン、フィードの日付、言語、マスキングのモード、`pack_sha256` |

| `00-pack-manifest.json.sig` | 署名した場合のみ：マニフェストに対する Ed25519 の署名 |

| `01-scope-and-authorization/` | 許可の記録の要約、スコープの要約、テストの時間枠と Tier |

| `02-methodology.html` / `.md` | チェックをどのように行ったか、フィードとその日付、AI の利用に関する記述 |

| `03-limitations.md` | スキャンでは評価できないこと、カバー範囲のギャップ、ASV／QSA／CPA に関する免責事項 |

| `04-control-evidence-matrix.csv` / `.json` / `.html` | 管理策、ステータス、根拠（直接または継承）、チェック、指摘事項、証拠のフィンガープリント、検証結果 |

| `05-readiness/<framework>.csv` / `.html` | 適用宣言書の形式の準備状況シート。組織自身が記入する空欄の列があります |

| `06-findings.csv`、`06-unmapped-findings.csv` | 指摘事項と、管理策に対応付けられていない指摘事項 |

| `07-evidence-verification.json` | すべての証拠ファイルの再ハッシュ（VERIFIED、MISSING、TAMPERED、REJECTED）と、ハッシュチェーンの確認 |

| `08-chain-of-custody.md` / `.json` | 誰がいつパックを作成したか、および空欄の引き渡し記録 |

| `09-attributions-and-notices.md` | フレームワークとデータソースの出典表示、Apache-2.0 の告知 |

| `report-model.json` | マスク済みのレポートデータ |

| `evidence/` | 証拠ファイルを含めた場合のみ |

エンゲージメントの `reporting.credentialDisclosure` が `full` でない限り、ID はマスクされます。マスク
モードでは、生の証拠マニフェストは含めず、代わりにマスクしたコピーとチェーンの確認結果を含めます。
README にもそのように記載されます。

## Axoltek で実行する

**GUI での操作。** GUI を開き（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）、
エンゲージメントを選んで、**成果物** カード（ラベルキー `gui.card_deliverables`、help id
`deliverables`）に移動します。**監査人向け証拠パック**（`wiz.pack_title`、help id `auditorpack`）の
下で：

1. **パックの言語**（`wiz.pack_lang`）を選びます。管理策の ID と出典表示の行は英語のままです。
2. 監査人が必要とする場合にだけ **証拠ファイルを含める**（`wiz.pack_evidence`）にチェックを入れます。
   チェックを入れると、個人データに関する警告が表示されます。
3. 必要に応じて **運用者の鍵でパックに署名する**（`wiz.pack_sign`）にチェックを入れ、鍵に
   パスフレーズがある場合は欄に入力します。
4. **監査人向け証拠パックを作成**（`wiz.pack_build`）を押し、次に **パックをダウンロード**
   （`wiz.pack_download`）を押します。

**CLI。** `tools/` フォルダ（Python のインポートのルート）から実行するか、リポジトリのルートから
`PYTHONPATH=tools` を設定して実行します。

| タスク | コマンド |
|---|---|
| パックを作成する | `python -m axoltek.report.cli auditor-pack <engagement>` |
| フレームワークと言語を選ぶ | `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` を追加 |
| 展開した状態でも書き出す | `--dir <engagement>/report/auditor-pack-review` を追加（新しいフォルダか空のフォルダ） |
| 証拠ファイルを含める | `--include-evidence` を追加（上記の個人データの警告を参照） |
| 署名済みの許可の文書を含める | `--include-authorization-doc` を追加 |
| 署名する | `--sign --signing-key <operator key PEM>` を追加。パスフレーズは `AXOLTEK_KEY_PASSPHRASE` または `--passphrase-stdin` から |

`python -m axoltek.report.auditor_pack <engagement>` も同じオプションを受け付けます。

**保存先。** 既定では `<engagement>/report/auditor-evidence-pack.zip` です（GUI では
`auditor-pack-<UTC time>.zip` という名前になります）。エンゲージメントの中では、zip は `report/` の下に
だけ置くことができ、`evidence/` の下には決して置けません。コマンドはパックの `pack_sha256` を表示
します。

**Tier。** Tier 1。作成はローカルのエンゲージメントのファイルを読み、パックだけを書き込みます。
ネットワークや対象に触れることは決してありません。

## パックを検証する（送付前と、監査人の側で）

まだ専用のコマンドはありません。Python の補助関数を使います（`tools/` から）：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

署名者も確認するには、運用者の公開鍵ファイルを 2 つ目の引数として渡します：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

結果はわかりやすい言葉で読み取ってください：

- `ok: true` かつ `pack_sha256_ok: true`：一覧にあるすべてのファイルが一致し、何も追加も削除もされて
  おらず、マニフェストの記述も変わっていません。
- `mismatched`、`missing`、`unlisted` が空でない：パックは作成後に変更されています。信頼せず、作り
  直してください。
- `signature: valid` かつ `key_trusted: true`：指定した鍵で署名されています。
- `signature: valid-embedded-key-unverified`：マニフェストは署名ファイル内の鍵と一致しています。これは
  完全性を証明しますが、誰が署名したかは **証明しません**。`key_fingerprint` を、別の経路（電話、
  対面）で運用者と照合してください。
- `signature: absent`：パックは署名なしで作成されました（既定）。問題ありません。完全性は、別の経路で
  監査人に送る `pack_sha256` によって担保されます。
- `signature: missing` または `invalid`：パックを信頼できないものとして扱ってください。

## 引き渡し

1. 監査人に zip を渡し、**別の経路** でその `pack_sha256`（署名している場合は運用者の鍵の
   フィンガープリントも）を伝えます。
2. `08-chain-of-custody.md` にある空欄の引き渡し記録をテンプレートとして、引き渡し（渡した人、
   受け取った人、日付、方法、パックの SHA-256）を記録します。その記録はパックの **外** に保管して
   ください。パック内のファイルを 1 つでも編集するとフィンガープリントが変わり、パックの検証が失敗
   します。
3. zip は **暗号化されていません**。組織の外に出す場合は暗号化し（たとえば 7-Zip の AES-256 の
   アーカイブや、監査人の安全なポータル）、アーカイブのパスワードは別の経路で送ってください。
4. 準備状況シートの適用可否、理由、実施状況の列は組織が記入するものであることを、監査人に念押しして
   ください。

## ルール

- 「改ざんを検知できる（tamper-evident）」という表現だけを使ってください。認証・準拠・意見を主張する
  ことは決してしないでください。
- ユーザーが監査人に必要だと確認しない限り、証拠ファイルは含めません。
- チャットでパスフレーズやパスワードを求めたり扱ったりすることは決してしないでください。
- 機械翻訳されたパックには英語版が参照版であることが記載されます。要約するときもその注記を残して
  ください。
- マトリクスのステータスの意味については、`compliance-framework-mapping` スキルを使ってください。

詳しくは [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md)（セクション 5）と
[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（セクション 6.4）を参照してください。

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
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
| `wiz.pack_lang` | Language of the pack | パックの言語 |
| `wiz.pack_evidence` | Include the evidence files | 証拠ファイルを含める |
| `wiz.pack_sign` | Sign the pack with my operator key | 運用者の鍵でパックに署名する |
| `wiz.pack_build` | Build auditor evidence pack | 監査人向け証拠パックを作成 |
| `wiz.pack_download` | Download the pack | パックをダウンロード |
<!-- labels:end -->

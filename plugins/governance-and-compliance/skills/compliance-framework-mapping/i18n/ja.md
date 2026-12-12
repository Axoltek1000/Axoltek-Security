<!-- translation: lang=ja source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# コンプライアンスフレームワークへの対応付け（`compliance-framework-mapping`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

このスキルは、指摘事項がどのフレームワークの管理策に関係するか、そしてスキャンでは何も言えない管理策は
どれかを、わかりやすい言葉で説明します。フレームワークについて合格／不合格の判定をすることも、管理策が
満たされていると言うことも決してありません。そのような意見を出せるのは、認定を受けた監査人（PCI DSS
では QSA または ASV）だけです。

すべての出力には **「整合の目安であり、認証ではありません」** というラベルが付きます。ユーザーに結果を
要約するときも、この表現を残してください。

## 正直に言えること

- 「これらの指摘事項は、これらの管理策に関係しています」（対応付け）。
- 「この管理策について、評価でギャップを確認しました」または「テストした範囲ではギャップを確認しません
  でした」。
- 「スキャンではこの管理策をテストできません。組織がその証拠を示す必要があります。」
- 「この管理策は、今回のエンゲージメントでは評価していません。」

## 決して言ってはならないこと

- 「準拠している」「合格」「満たしている」「認証済み」「証明済み」「監査対応済み」「SOC 2 報告書」
  「適用宣言書」「ASV スキャン」「QSA による評価」。
- コンプライアンスの割合。ギャップビューには **技術的なカバー率** の数値があります。技術的にテスト可能な
  管理策のうち、実際にテストされたものの割合です。必ずラベルとともに示し、スコアではないことを説明して
  ください。

## 同梱されているフレームワーク

カタログは `data/controls/` にあります（スキーマは `axoltek.control-catalog/2`。CIS v8、Essential
Eight、NZ PSR、AI のカタログは `/1`）。各カタログには、管理策の ID と **Axoltek 独自の短いタイトル**
（最大 90 文字）が入っています。ISO、AICPA、PCI SSC、CIS のテキストは一切同梱していません。正式な
文言が必要な場合、ユーザーは自分がライセンスを持つ規格の写しを読む必要があります。

| フレームワークのキー（このとおりに使う） | 内容 | 注記 |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022、附属書 A の全 93 管理策と箇条 4〜10 | 箇条は参照のみです（スキャンではテストできません） |

| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria（2017 年、着眼点は 2022 年に改訂） | 準備状況の証拠であり、SOC 2 報告書では決してありません |

| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | 多くの管理策はカード会員データ環境にだけ適用されます（下記参照）。一部の要件番号には *（参照は要確認）* の印があります |

| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | 他のすべてのカタログが参照する **ハブ** です |

| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020：IPP1〜13、IPP3A、第 6 部の侵害に関する義務 | 侵害に関する義務の ID には、条項番号が確認されるまで `ref_status: "verify"` が付きます |

| `GDPR` | EU GDPR のセキュリティ、説明責任、侵害、移転に関する条項 | 第 32 条 1 項 (d) は `partial` だけです。1 回のエンゲージメントは 1 回のテストであり、定期的なプロセスではありません |

| `MX-LFPDPPP-2025` | メキシコ LFPDPPP（DOF 2025-03-20）、原則に基づく ID | 条番号はまだ要確認です。2010 年の法律も同じ名前なので、必ず DOF の日付を示してください |

| `NZISM-NZPA`、`NZ-PSR`、`HIPAA-Security`、`ASD-Essential-Eight`、`CIS-Controls-v8` | ギャップビューのある他のフレームワーク | CIS の行には番号と独自の短い名前だけを同梱しています |

`ISO-IEC-42001-2023`、`NIST-AI-RMF-1.0`、`OWASP-LLM-Top10-2025`、`OWASP-Agentic-Threats`、
`MITRE-ATLAS`、`Google-SAIF` は AI ガバナンスのカタログです。これらには `ai-governance-admin-pack`
スキルを使ってください。

**翻訳。** 管理策のタイトルは、現時点では英語のデータです。言語ごとのタイトルの対応表は、今後の
リリースでカタログファイルに追加される予定です。それまでは、ユーザー向けの説明は翻訳し、管理策の ID と
フレームワークのキーは英語のままにしてください。

## 対応付けの仕組み

1. **チェックと管理策の対応表**（`data/check-control-map.json`、スキーマ
   `axoltek.check-control-map/2`）。各チェック ID（完全一致、または `vuln-osv-*` のようなグロブ）は、
   それが証拠を提供する管理策を、フレームワークごとに `direct` または `supporting` として一覧にします。
   すべてのエントリは NIST CSF 2.0 に対応付けられ、ISO、SOC 2、PCI にも対応付けられるか、正直な `na` の
   理由が示されます。
2. **ステータスを決めるのは直接の証拠だけです。** `supporting` の対応付けと、「関連している可能性あり
   （NIST CSF ハブ経由）」にすぎない管理策は、参考として表示されるだけで、ステータスを変えることは
   ありません。
3. **対応付けのない指摘事項は、対応付けなしとして一覧にされます。** ツールが管理策を推測することは
   決してありません。

### ギャップビューのステータス（管理策ごとに 1 つ、最初に一致したルール）

| ステータス | わかりやすい意味 |
|---|---|
| `not_assessable` | スキャンではテストできません（ポリシー、人、契約）。組織が証拠を示す必要があります。 |

| `out_of_cde_scope` | PCI のみ：カード会員データ環境に適用される管理策で、スコープ内のどのホストもその一部としてタグ付けされていません。 |

| `gap_observed` | 指摘事項（未解決のもの）または失敗したチェックが、この管理策に直接対応付けられています。 |

| `partial_evidence` | チェックは合格しましたが、スキャンでカバーできるのはこの管理策の一部だけです。 |

| `no_gap_observed` | 直接対応付けられ、実行されたチェックがすべて合格しました。これは「準拠している」という意味では **ありません**。テストした範囲だけが対象です。 |

| `coverage_unknown` | チェックは対応付けられていますが、どれも結果の記録を残していません。 |

| `not_assessed` | 直接の対応付けがない、または対応付けられたチェックがエラーになったかスキップされました。 |

### PCI DSS：カード会員データ環境（CDE）

CDE 専用とされた管理策は、スコープファイルでスコープ内のホストが CDE としてタグ付けされていない限り、
`out_of_cde_scope` と表示されます。どのホストがカードのデータを保存、処理、送信するかをユーザーに尋ね、
それを `scope.json` の `reporting.cde.hosts`（IP アドレス）または `reporting.cde.cidrs` に記録して
もらってください。CDE のホストは、スコープ内にもある場合にだけ数えられます。どのホストが CDE かを
推測することは決してしないでください。

## Axoltek で実行する

**GUI での操作。** GUI を開き（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）、
エンゲージメントを選んで、**成果物** カード（ラベルキー `gui.card_deliverables`、help id
`deliverables`）に移動します。**レポートに含めるフレームワーク**（`wiz.fw_title`、help id
`frameworks`）で：

1. ユーザーが従っているフレームワークにチェックを入れます。一覧には、各カタログのバージョンと、
   スキャンでテストできる管理策の数が表示されます。
2. **フレームワークの選択を保存**（`wiz.fw_save`）を押します。これはエンゲージメントの `scope.json`
   の `reporting.frameworks` に書き込むだけです。
3. いつもどおりレポートを作成します。選んだフレームワークごとに、ギャップビューのセクションが追加され
   ます。

ユーザーが何も保存しない場合、レポートは組織プロファイル（`data/org-profiles.json`）の既定値を使うか、
フレームワークのセクションを表示しません。

**CLI。** `tools/` フォルダ（Python のインポートのルート）から実行するか、リポジトリのルートから
`PYTHONPATH=tools` を設定して実行します。

| タスク | コマンド |
|---|---|
| 選んだフレームワークのギャップビュー付きのレポート | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| 同じものを別の言語で | `--lang de` を追加（en、es、fr、de、it、pt、ja、ko、zh-Hans、zh-Hant） |
| 取締役会や規制当局向けの表示も | `--variant board` または `--variant regulator` を追加 |
| メンテナー向け：レビュー用に新しい対応付けを提案する | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

`--frameworks` のキーは、読み込まれたカタログ（上の表）と完全に一致する必要があり、それ以外は拒否され
ます。`suggest_mappings` は、NIST CSF ハブを通じて見つかった候補のレビュー用 CSV を書き出すだけです。
`data/check-control-map.json` を編集することは決してありません。人が各行をレビューし、手で対応表を
編集します。

**保存先。** ギャップビューは `<engagement>/report/posture-report.html` と `.md`（および読み手別の版の
ファイル）の中にあります。フレームワークの選択は `scope.json` にあります。

**Tier。** Tier 1。ローカルのファイル（カタログ、対応表、レポートモデル、チェックの結果）を読むだけです。
ネットワークや対象に触れることは決してありません。

**結果の確認方法。** レポートのフレームワークのセクションを開き、次を確認します：「整合の目安であり、
認証ではありません」のラベルがあること。スキャンでテストできない管理策が `not_assessable` と表示されて
いること。カバー率の数値にラベルが付いていること。対応付けのない指摘事項がある場合は、「フレームワークの
管理策に対応付けられていない指摘事項」の一覧が表示されること。

## ルール

- 対応付けは Axoltek 独自の言葉による手引きです。結果を顧客、監査人、取締役会に渡すときは、必ずそう
  伝えてください。
- ユーザーがライセンスを持つ写しからであっても、規格のテキストを指摘事項、対応付け、カタログ、チャットの
  回答にコピーすることは決してしないでください。代わりに管理策の ID を示します。
- *（参照は要確認）* は正直に扱ってください。その ID はまだ変わる可能性があるとユーザーに伝えます。
- 正式な意見が必要な場合は、認定を受けた監査人を案内してください（ISO 27001 の認証機関、SOC 2 では CPA
  事務所、PCI DSS では QSA または ASV、プライバシー法ではプライバシーに詳しい弁護士）。
- 証拠を監査人に渡すには、`auditor-evidence-pack` スキルを使ってください。
- エンゲージメントのデータそのものに関するプライバシーの請求には、`privacy-dsar-pii-retention`
  スキルを使ってください。

詳しくは [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) と
[docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md) を
参照してください。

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
<!-- labels:end -->

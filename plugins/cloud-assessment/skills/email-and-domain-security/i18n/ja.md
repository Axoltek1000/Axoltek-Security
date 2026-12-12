<!-- translation: lang=ja source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# メールとドメインのセキュリティ

攻撃者は政府機関になりすまして、一般の人々やほかの部署にフィッシングを仕掛けます。そのため、誰でも
なりすませるドメインは、市民や取引先にとって直接のリスクになります。このスキルは、外部から確認
できる DNS とレコードの照会を使って、組織自身のメール認証とドメインの衛生管理の状態を評価します。
メールは送信せず、なりすましも一切行いません。

**前提条件：** スコープの確認が完了し、スコープ内のドメインとメール送信サービスが
`engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。公開 DNS のレコードの
読み取りと、公開されたポリシー（SPF、DKIM、DMARC、MTA-STS、TLS-RPT、DNSSEC、BIMI）の分析は
非侵入的で、Tier 1（読み取り専用、自律実行）です。テストメールの送信、なりすまし、第三者や職員に
対するフィッシング形式のテストは、どれもせいぜい Tier 2 であり、ここでは範囲外です。別途調整して
ください。自分が所有していないドメインになりすましたり、テストしたりしてはいけません（どの Tier でも
禁止）。

## メール認証を評価する（SPF、DKIM、DMARC）

- **SPF。** 存在し、構文が正しく、ハード/ソフトフェイルで終わっていること。`+all` は決して使いません。
  DNS 参照の上限 10 回を超えていないこと、正規の送信元がすべて含まれていることを確認します。
- **DKIM。** 送信サービスごとに署名が設定され、十分な鍵長（1024 より 2048 ビットの RSA が望ましい）で、
  鍵が古いまま放置されずにローテーションされていること。
- **DMARC。** なりすまし対策の中心です。ポリシーを正直に評価し、段階的な強化を促してください：
  `p=none` は監視のみで、目標は `p=quarantine`、そして `p=reject` による強制です。`rua`/`ruf` の
  集計レポートとフォレンジックレポートが設定され監視されていること、SPF/DKIM のアライメントが
  成り立っていることを確認します。

## 通信とドメインの衛生管理を評価する

- **MTA-STS + TLS-RPT。** 受信メールに TLS を必須にする MTA-STS のポリシーがあって強制されており、
  配送の失敗が報告されるよう TLS-RPT があること。
- **DNSSEC。** 名前解決を簡単に改ざんされないよう、ゾーンが署名されていること。信頼の連鎖が検証
  できることを確認します。
- **BIMI（任意）。** ブランドのインジケーターを使っている場合は、DMARC が強制されているドメインで
  使われていることを確認します。強制のない BIMI には意味がありません。
- **類似ドメイン / タイポスクワッティングへの意識。** 組織になりすます可能性のある、登録済みの
  類似ドメインやホモグリフのドメインを組織が監視しているかを記録します。パッシブな意識の確認のみで、
  第三者のドメインを調べたり、やり取りしたりしてはいけません。

## ツール

チームで実行する、例示的で非侵入的なもの：レコードの照会には `dig` / `nslookup`、繰り返し可能な
状態チェックには `nuclei` の DNS とメールのテンプレート、そして公開されている DMARC/SPF/MX の
分析ツール。ツールとバージョンを記録します。これらは公開されたレコードを読むもので、メールの送信、
なりすまし、第三者に対するテストは行いません。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（ドメインは
マスクする）、証拠（公開された DNS レコードまたは分析ツールの出力。送信したメールの出力は決して
使いません）、ビジネスへの影響（組織になりすまして市民や職員にフィッシングを仕掛けられる）、対処
（例：SPF を厳しくする、DKIM を追加する、DMARC を reject まで進める）、フレームワークの参照（NZISM の
メール、NZ PSR、CIS Control 9（Email and Web Browser Protections）、NIST CSF 2.0 の Protect）。
根本原因で重複を除き、未検証の項目は `candidate`（もっともらしい）とします。

## 安全上の注意

- 既定では非侵入的です：公開 DNS とレコードの読み取りのみ。このスキルでは、テストメールの送信、
  なりすまし、職員や第三者に対するフィッシング形式のテストは行いません。
- 類似ドメインや第三者のドメインを調べたり、登録したり、やり取りしたりしてはいけません。意識して
  いるかの記録のみです。見つかったエンドポイントにデータを送信してはいけません。
- 行った照会は `activity-log.md` に記録し、機密性の高いものは `safety-ruleset` に従って扱って
  ください（マスクし、決して貼り付けない）。
- `external-exposure-and-ddos-resilience`（境界でのメールの状態も扱います）を拡張するスキルです。
  `risk-scoring` でスコアを付け、`maturity-benchmark` でベンチマークし、`engagement-orchestrator` に
  報告します。

## Axoltek で実行する

Axoltek は、このスキルの DNS の部分を、すべての評価の実行で自動的に **Tier 1** で実行します（読み取り
専用の公開 DNS の照会。メールは送信せず、なりすましも行いません）。

**チェックする内容。** `scope.json` の `inScopeDomains` にある各ドメインについて：MX、SPF（トークンに
分解し、`redirect=` をたどり、`+all`、`?all`、neutral、複数のレコードを指摘）、DMARC（ポリシー、
部分的な強制としての 100 未満の `pct`、サブドメインのポリシー `sp=`）、決まった一般的なセレクターの
一覧（`selector1`、`selector2`、`s1`、`s2`、`google`、`default`、`k1`、`mail`、`mandrill`、`smtp`、
`dkim`）での DKIM、MTA-STS の TXT レコード、DNSSEC（ゾーンの DNSKEY **と** 親ゾーンの DS レコード）。

**自動化されていないもの（上記のとおり手作業で行ってください）。** TLS-RPT、HTTPS 上の MTA-STS の
ポリシーファイル、BIMI、DKIM の鍵長、独自のセレクターでの DKIM、SMTP の STARTTLS とオープンリレーの
動作、類似ドメインへの意識。「DKIM が検出されない」は、単にドメインが一覧にないセレクターを使って
いるだけの可能性があります。ないと報告する前に、メール管理者に確認してください。

**GUI での手順。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **01 · スコープ & エンゲージメント**（`gui.card_scope`、help id `scope`）でエンゲージメントを
   選びます。そのドメインは `scope.json` の `inScopeDomains` から取得されます（スコープのプリセット
   で設定するか、ファイルを編集して設定します）。実行の概要では、それらが **公開ドメイン
   （メール/DNS）**（`js.kv_domains`）として一覧表示されます。
2. **セキュリティ評価を実行**（`gui.btn_run`）を押します。メールのチェックは「Expanded Posture
   Discovery」のフェーズで実行されます。
3. 任意、Tier 2：**02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`、タスクの承認は
   help id `tier.tasks`）で、タスク `T2-EMAIL-SPOOFCHECK-01` を承認します。同じ DNS の証拠から
   DMARC と SPF の強制を再チェックし、検証の結果を記録します。メールの送信も、STARTTLS や
   オープンリレーのテストも **行いません**。その概要にもそう記載されます。
4. **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）で結果を
   確認します。**レポートに含めるフレームワーク**（`wiz.fw_title`、help id `frameworks`）で対応付けを
   行います。

**CLI。** `tools` フォルダーから実行します。

| 作業 | コマンド |
|---|---|
| ガイド付きのフル実行（メールのチェックを含む） | `./easy-run.ps1 -Tier 1` |
| 拡張された探索のみ（メールと、スコープ内のほかの態勢モジュール） | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Tier 2 の DMARC/SPF の検証 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| レポートを作り直す | `./build-report.ps1 -EngagementDir <engagement>` |

**出力の保存先**（エンゲージメントフォルダー内）：

- `assets/email-domain-posture.json`：評価したドメインごとに 1 件の記録。
- `assets/email-domain-unassessed.json`：SPF または DMARC の照会に **失敗した** ドメイン。これらは
  「未評価」であって合格ではなく、レポートでは対象範囲の抜けとして一覧表示されます。
- `findings/F-NNNN.md`：DMARC がない、または監視のみ、SPF が緩いなどの指摘事項で、
  `ConvertTo-Findings.ps1` が書きます。
- `assets/tier23-validation-results.json`：実行した場合の `T2-EMAIL-SPOOFCHECK-01` の結果。
- `report/posture-report.html`：作成されたレポート。

**確認方法。** `assets/email-domain-posture.json` を開き、あるドメインの `spfRecord` と
`dmarcRecord` を、手作業の `nslookup -type=TXT _dmarc.<domain>` と比べます。ドメインに問題がないと
言う前に、`assets/email-domain-unassessed.json` を確認してください。照会には Windows の
`Resolve-DnsName` を使います。Linux や macOS では、ドメインが「unassessed」のファイルに入ることが
想定されるため、`dig` を使って手作業でチェックしてください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `help.scope.title` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `js.kv_domains` | Public Domains (Email/DNS) | 公開ドメイン（メール/DNS） |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 タスクの承認 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
<!-- labels:end -->

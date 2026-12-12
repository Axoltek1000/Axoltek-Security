<!-- translation: lang=ja source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# リスクの採点（`risk-scoring`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

一貫性こそがすべてです。同じ弱点は、どの作業領域やどのセッションで見つかったかに関係なく、同じ評価を
受けなければなりません。最終的なレポートが 1 つの比較可能な一覧として順位付けできるよう、すべての
指摘事項を同じ方法で採点し、同じスキーマで記録してください。

## 評価の方法：技術的な深刻度 × ビジネスの背景

**1. 技術的な深刻度（CVSS から始めます）。** 脆弱性は、エンゲージメントごとに **1 つの** CVSS
バージョンで採点し、どれを使ったかを記録します。既定では CVSS v3.1 を使います（ベンダーのアドバイザリ
や NVD のデータの多くは、まだこれで公開されています）。v4.0 は、エンゲージメント全体で v4.0 を使う場合
だけにします。同じベクトルでも異なる数値になるため、1 つの登録簿の中でバージョンを混在させないで
ください。ルール：

- **ベクトル文字列** と `cvss_version` を記録します。スコアは、公式の FIRST の計算ツール（またはそれを
  再現するコード）でベクトルから計算し、手で入力したり、深刻度の言葉から推測したりしないでください。
- その CVE についてベンダーや NVD のベクトルがある場合は、それを使い、出典を示します。ない場合は自分で
  ベクトルを書き、確信の持てない指標について説明します。
- ベクトルを作れない場合（たとえば設定やプロセスのギャップ）は、`cvss: n/a (not scored)` と
  `cvss_version: n/a` と書き、手順 3 の定義で指摘事項を評価します。既定値として 5.0 を使わないで
  ください。

基本スコアから、根拠を説明できる出発点の区分が得られます。

| CVSS 基本値 | 出発点の区分 |
|---|---|
| 9.0〜10.0 | Critical |
| 7.0〜8.9 | High |
| 4.0〜6.9 | Medium |
| 0.1〜3.9 | Low |

**2. ビジネスの背景で調整します**（区分を 1 つ上げるか下げ、その理由を指摘事項に書きます）：

- **露出**：インターネットに面している、または全職員から到達できる → 上げる。少数しか到達できない、
  分離された管理用 VLAN に隔離されている → 下げる。
- **データ／機能の機微性**：個人データ、財務システム、正式な土地／記録のデータ、国家的に重要なシステムに
  関わる → 上げる。
- **現時点での悪用可能性**：公開されたエクスプロイトがある、認証が不要、CISA Known Exploited
  Vulnerabilities カタログ（KEV）に載っている、または EPSS の確率が高い → 上げる。KEV の状態、EPSS の
  スコア／パーセンタイル、スナップショットの日付を記録します（`threat-intel-and-vuln-prioritisation`
  を参照）。脅威インテリジェンスは古くなります。
- **補完的な管理策**：セグメンテーション、MFA、WAF、Zscaler のゼロトラストによる仲介、EDR、それを検知
  できる監視によって実際に緩和されている → 下げる（その管理策と、それが実際に適用されることをどう確認
  したかを記載します）。
- **攻撃経路の連鎖**：Critical の攻撃経路でピボットになっている Medium は、相互参照したうえで、その経路の
  深刻度で報告します。

**3. 定義に照らして妥当性を確認します：**

- **Critical**：簡単に悪用でき、影響が大きく、ドメイン／テナント／データの侵害につながる可能性が高い。
  今すぐ修正します（緊急変更）。
- **High**：深刻で、ほどほどの労力や条件で悪用できる。数日以内に修正します。
- **Medium**：実際の弱点だが、連鎖や条件が必要。数週間以内に修正します。
- **Low**：軽微／多層防御／堅牢化。機会があれば修正します。
- **Info**：直接のリスクはない。認識のために記録します。

**4. SSVC 方式の考え方で対応を決めます**（CVE に基づく指摘事項の場合）：悪用の状況（活発に悪用中／
PoC あり／なし）、露出、業務への影響を組み合わせて、`ssvc_decision` を **Act**、**Attend**、
**Track\***、**Track** のいずれかにします（判断していない場合は `not assessed` と書きます）。判断は対処の
期限を決め、深刻度の区分は順位を決めます。キー `ssvc` を使う古い指摘事項も `build-report.ps1` で
読み込まれます（旧来の別名）。新しい指摘事項には `ssvc_decision` と書いてください。

最終的な深刻度が CVSS の出発点の区分と異なる場合は、それを動かしたビジネスの背景の要因を挙げた、書面の
根拠が必要です。それを `severity_rationale`（1 行）に書きます。レポートはこれをリスクの背景の横に
表示します。

## 指摘事項のスキーマ（`engagement/findings/` に指摘事項ごとに 1 ファイル）

これは `tools/templates/finding.template.md` と同じ約束事で、`tools/ConvertTo-Findings.ps1` が
書き出し、`tools/build-report.ps1` が表示します。キー名はこのとおりに使ってください。レポートが知らない
キーは表示されません。各値は 1 行に収めます。

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### 確認済みか潜在的か（認証付きチェック）

弱点が存在するとどれだけ確信しているかは、それがどれだけ深刻かとは別のものです。両方を残してください。

- **potential**（潜在的）：ネットワーク越しに見えたバージョンバナーから一致したもの（`nvd-banner`）。
  バックポートやベンダーのパッチでバナーは誤解を招きやすいため、「可能性がある」として扱います。
- **可能性が高い（認証付きで取得したバージョン）**：ログインして正確にインストールされたバージョンを読み取りましたが、
  アドバイザリのデータでは確実なことが言えなかったもの。
- **確認済み（認証付き）**：信頼できる情報源（Microsoft の更新データ、OSV 経由の
  ディストリビューションのパッケージアドバイザリ、endoflife.date、または堅牢化ルール）と、インストール
  されたバージョンが一致したもの。

認証付きの収集（ログインを使った WinRM または SSH）は **Tier 2** です。署名済みの承認、最初の接続の前に
GUI で承認された SSH のホストキー、そしてユーザーが GUI か自分のコンピューターの環境変数にだけ入力する
ログイン（Linux ではパスワードではなく SSH キーを使います）が必要です。チャットでユーザーにパスワード、
キー、トークンを決して求めないでください。

認証付きチェックが潜在的な指摘事項を確認すると、レポートはそれらを 1 つの指摘事項に統合します。信頼
できるデータが修正のインストール済みを示している場合、潜在的な指摘事項は除外され、情報源とデータの日付
とともに別に一覧表示されます。指摘事項が確認済みになったからといって深刻度を上げたり、潜在的にすぎない
からといって下げたりしないでください。確信度が変えるのは表現と再テストの緊急度であり、CVSS のベクトル
ではありません。

**ベンダーの修正がまだない** パッケージの修正の欠如も、指摘事項です（最も深刻な CVE で評価し、対処は
緩和と監視になります）。

### フィードの鮮度

KEV、EPSS、Microsoft の更新データ、OSV のアドバイザリ、endoflife.date はスナップショットです。`kev` と
`epss` には必ずスナップショットの日付を書き、レポートを作成した時点でデータがどれだけ古かったかを
伝えてください。数日以上古いデータからの KEV の状態は間違っていることがあります。「no (not in KEV)」に
頼る前に、データを更新してください。

## ルール

- ステータスは正直に保ってください。**candidate** = アナリストの検証を待っているツールの生のシグナルや
  ヒューリスティック。**validated** = 決定論的な読み取り専用の観測。**confirmed** = アナリストが確認し、
  悪用／観測の経路を説明したもの。自動処理が書き込むのは `candidate` か `validated` だけで、
  `confirmed` を書くのはアナリストだけです。深刻度を上げるために指摘事項を格上げしないでください。
  自動スキャナーの検出、ヒューリスティック、証拠で「unconfirmed」とされたものはすべて `candidate` から
  始まります。合成／デモデータ（`synthetic: true`）が、実際のレポートで指摘事項になることは決して
  ありません。
- すべての Critical／High には、証拠と、担当者がすぐ動ける具体的な対処が必要です。チームが対応できない
  指摘事項は、半分の指摘事項にすぎません。
- 重複をまとめてください。40 台のホストにまたがる同じ根本原因は、影響件数付きの 1 つの指摘事項であり、
  40 件の指摘事項ではありません。重複をまとめたことで対処からホストが漏れないよう、影響を受けるすべての
  資産を一覧にしておきます（または件数と、完全な一覧への参照を示します）。

## Axoltek で実行する

- **GUI：** 採点は実行（`gui.btn_run`、「セキュリティ評価を実行」、help id `run.controls`）の中で
  自動的に行われます。脆弱性データは、セクション `wiz.cw_vuln_title`「このコンピューター上の脆弱性
  データ」（help id `vulndata`）で最新に保ってください。認証付きの結果は `wiz.cw_res_title`「認証付き
  チェックの結果」（help id `cred.results`）の下に表示されます。採点済みの一覧は、カード
  `gui.card_deliverables`（help id `deliverables`）で確認します。
- **CLI**（PowerShell で、リポジトリのルートから、`$env:PYTHONPATH = 'tools'` を設定した後に実行）：

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  CVSS の補助関数は `(base score, severity, impact, exploitability)` を表示します。例：
  `(9.8, 'Critical', 5.87, 3.89)`。
- **結果の保存先：** `findings/` の指摘事項ファイル（指摘事項ごとに 1 つ）、`report/report-model.json`
  の補強された事実（`in_cisa_kev`、`epss_score`、`epss_percentile`、`confidence_badge`、
  `disproved_findings`）、そして `lifecycle/triage.json` のアナリストの状態、SLA の期限、修正までの
  時間。
- **Tier：** 採点そのものには不要です（ファイルを読むだけです）。*確認済み* の指摘事項の裏付けとなる
  認証付きの証拠は、Tier 2 で収集されたものです。
- **結果の確認：** `report/report-model.json` のすべての Critical／High に証拠と対処があること。`kev`
  と `epss` にスナップショットの日付があること。`confidence: potential` の指摘事項が確認済みとして
  説明されていないこと。`lifecycle.store metrics` が想定どおりの期限切れ件数を表示すること。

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
| `wiz.cw_vuln_title` | Vulnerability data on this computer | このコンピューター上の脆弱性データ |
| `help.vulndata.title` | Vulnerability data | 脆弱性データ |
| `wiz.cw_res_title` | Credentialed results | 認証付きチェックの結果 |
| `help.cred.results.title` | Credentialed results | 認証付きチェックの結果 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
<!-- labels:end -->

<!-- translation: lang=ja source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 外部への露出と DDoS への耐性

インターネットに面しているものは、攻撃者が最初に目にするものです。このスキルは、組織自身の外部の
攻撃対象領域を非侵入的に洗い出し、そのうえで、境界が大量のトラフィックやアプリケーション層の
フラッド攻撃に *耐えられるか* を評価します。評価はすべてアーキテクチャと設定のレビューで行い、
負荷を発生させることはありません。

**前提条件：** スコープの確認が完了し、スコープ内のドメイン/IP 範囲/サービスが `engagement/scope.md`
に記載され、`safety-ruleset` のもとで作業していること。パッシブな偵察と、読み取り専用の設定/
アーキテクチャのレビューは Tier 1（自律実行）です。パッシブな偵察を超える能動的な調査（ポート
スキャン、サービスへの問い合わせ）はすべて Tier 2（人による承認）で、事業者のテストのポリシーを
守る必要があります。**DDoS への耐性は、設計と設定のレビューだけで評価します。** サービス妨害攻撃の
実行やシミュレーション、停止するまでの負荷テスト、環境に対する実際のストレス/フラッドは、どの Tier
でも禁止されています。例外はありません。

## 外部の攻撃対象領域を把握する（非侵入的）

1. **まずパッシブな発見を行います。** OSINT、証明書の透明性（CT）のログ、パッシブ DNS、WHOIS、公開の
   検索を使ってドメイン、サブドメイン、ホストを列挙し、忘れられた資産やシャドー資産に触れずに
   見つけ出します。
2. **露出したサービス。** パッシブな情報源/登録情報から、公開すべきでないインターネットに面した
   サービス、ポート、管理インターフェースを一覧にします。確認のための能動的なポート/サービスの
   スキャンは Tier 2 です。承認を得て、AWS/Azure/GCP のテストのルールを守ってください（事業者への
   事前の通知が必要なスキャンもあります）。
3. **TLS/DNS/メールの状態。** TLS のバージョン/暗号スイート/証明書の衛生管理、DNSSEC、メール認証
   （SPF、DKIM、DMARC のアライメントとポリシー）。

## DDoS への耐性を評価する（アーキテクチャのレビューで、攻撃はしない）

設定と文書を証拠として、*設計* をレビューします。

- **上流での吸収。** オリジンの前に CDN / WAF / マネージドの DDoS 防御サービス（例：クラウド
  ネイティブの DDoS 防御、スクラビング事業者）があり、どこまでを対象にしているか。エニーキャストに
  よる分散。
- **オリジンの保護。** オリジンの秘匿（オリジンを直接名前解決/ルーティングできない）、CDN/
  スクラバーだけを許可する IP の許可リスト、オリジンへの直接の経路が漏れていないか。
- **伸縮性と余裕。** オートスケーリングのポリシー、容量の余裕、レイヤー 7 のレート制限 / 接続数の
  制限。
- **プロセス。** インシデントの手順書、事業者の SLA とエスカレーションの経路、テスト済みの
  フェイルオーバー。耐性とは防止だけでなく、対応（Respond）と復旧（Recover）でもあります。

## ボットとアプリケーション層の防御を評価する

WAF のルールの適用範囲、リクエストのレート制限、クレデンシャルスタッフィングとスクレイピングへの
防御、CAPTCHA / JS チャレンジの状態。既存の管理策は補完的な要素として記録します。境界の
ファイアウォールや、内部のアプリの前に置かれたゼロトラストのアクセスブローカー（例：Zscaler）は
直接の露出を減らすため、実際に適用されている場合は評価に含めてください。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（資産/ドメインは
マスクする）、証拠（パッシブな情報源または設定/アーキテクチャの参照。攻撃の出力は決して使いません）、
ビジネスへの影響、対処、フレームワークの参照（NZISM、CIS Controls v8 の 12（Network Infrastructure
Management）と 13（Network Monitoring and Defense）、NIST CSF 2.0 の Protect/Detect/Respond/Recover
（耐性）、NZ PSR）。根本原因で重複を除き、未検証の項目は `candidate`（もっともらしい）とします。

## 安全上の注意

- 停止するまでの負荷テスト、実際の DoS/ストレス/フラッド、ボットネットや増幅攻撃のシミュレーションは
  決して行いません（禁止）。耐性についての結論は、設計と設定から導きます。
- 既定ではパッシブにとどめます。能動的な調査はすべて Tier 2 で、事業者のペネトレーションテストの
  ポリシーに従い、必要な場合は通知します。
- 見つかったエンドポイントに、フォーム、資格情報、データを送信してはいけません。能動的な手順は
  `activity-log.md` に記録してください。
- コントロールプレーンの露出は `cloud-posture-review` と組み合わせ、インベントリは
  `asset-discovery` から取得し、`risk-scoring` でスコアを付け、`engagement-orchestrator` に報告
  します。

## Axoltek で実行する

Axoltek は露出の把握の一部を自動化します。**DDoS とボットへの耐性は手法の説明のみで、組み込みの
自動化はありません**。Axoltek が負荷を発生させることは決してなく、ストレスやフラッドの機能も
ありません。

**1. まず所有を証明します。** オペレーターが所有を証明するまで、Axoltek はどの Tier でも、公開
インターネットのアドレスやドメインに触れることを拒否します。証明は DNS の TXT レコード
`axoltek-verify=<token>`（または 1 台のホスト上の `/.well-known/axoltek-verify.txt` ファイル）で、
30 日間有効です。これは、ツールキットが他人のシステムに対して使われるのを防ぐためのガードです。
回避する方法を決して提案しないでください。

- GUI：**AI 攻撃者への防御**（`aad.title`、help id `aad`）→ **所有者確認（公開対象）**
  （`aad.own_title`、help id `aad.ownership`）。**トークンを作成（未作成の場合）**
  （`aad.own_new_token`）を押し、TXT レコードを公開してから、**今すぐ DNS TXT を確認**
  （`aad.own_verify`）を押します。
- CLI（`tools` フォルダーから）：
  `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json` の後に
  `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json` を実行します。ある対象が
  許可されているかを確認するには
  `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`
  を使います。
- 出力：エンゲージメントフォルダーの `ownership/ownership-verification.json`。

**2. 自動で実行されるもの。**

- `inScopeDomains` のドメインについての *メールと DNS の状態*（SPF、DMARC、一般的なセレクターでの
  DKIM、MTA-STS、DNSSEC）。Tier 1 です。詳細と抜けについては `email-and-domain-security` を参照して
  ください。
- *インターネットに開いたクラウドのファイアウォールのルール*（管理用やデータベースのポートに
  `0.0.0.0/0` を許可する AWS のセキュリティグループと Azure の NSG）は、読み取り専用のクラウドの
  収集ツールから得られます。Tier 2 です。`cloud-control-plane-collection` を参照してください。
- スコープ内の公開対象の *ポートとサービスの発見* は、所有が証明されると、通常の評価の実行に
  含まれます。Axoltek は所有する対象についてこれを Tier 1 で許可していますが、このスキルでは上記の
  より厳しいルールを守ります：公開アドレスにスキャンを向ける前に人の明示的な承認を得て、クラウド
  事業者のテストのポリシーに従ってください。

**3. 自動化されていないもの。** 忘れられたポータルの証明書の透明性による発見は、組み込みの
ネットワーククライアントも GUI や CLI の入り口もない、制限付きのライブラリ関数としてのみ存在します。
`cloud-control-plane-collection` で説明しています。パッシブ DNS、WHOIS、OSINT、境界の TLS 暗号の
レビュー、WAF とボット管理のレビュー、DDoS のアーキテクチャのレビュー全体は、上記の各セクションの
とおり手作業のままです。

**Tier。** 所有の証明とパッシブなレビュー：Tier 1。クラウドの収集：Tier 2（認証付き）。通常の所有
対象のスキャンを超える能動的な調査：人が承認する Tier 2。負荷やフラッドのテスト：禁止。

**実行の GUI での手順。** **01 · スコープ & エンゲージメント**（`gui.card_scope`、help id `scope`）
→ **02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`）→ **セキュリティ評価を実行**
（`gui.btn_run`）→ **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id
`deliverables`）で結果を確認。

**実行の CLI。** `tools` フォルダーから：`./easy-run.ps1 -Tier 1`（最初に軽く確認するには
`-ScanProfile Quick` を追加）、その後 `./build-report.ps1 -EngagementDir <engagement>` でレポートを
作り直します。

**出力の保存先。** `ownership/ownership-verification.json`、`assets/inventory.json`（発見された
ホストとポート）、`assets/email-domain-posture.json`、`findings/`（指摘事項ごとに 1 つの Markdown
ファイル）、`report/posture-report.html`。

**確認方法。** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json` で、各証明が
`VALID` または `INVALID/EXPIRED` として一覧表示されます。有効な証明のない公開対象は、スキャンの
ガードによって拒否されます（拒否は実行ログに表示されます）。拒否された対象は評価されていません。
決して「問題なし」と報告しないでください。DDoS のレビューの証拠（アーキテクチャの図、事業者の設定、
手順書）は、`engagement/findings/` に自分で記録してください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `aad.title` | AI-Adversary Defence | AI 攻撃者への防御 |
| `help.aad.title` | AI-Adversary Defence | AI 攻撃者への防御 |
| `aad.own_title` | Ownership verification (public targets) | 所有者確認（公開対象） |
| `help.aad.ownership.title` | Ownership verification | 所有者確認 |
| `aad.own_new_token` | Create token (if missing) | トークンを作成（未作成の場合） |
| `aad.own_verify` | Check DNS TXT now | 今すぐ DNS TXT を確認 |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `help.scope.title` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
<!-- labels:end -->

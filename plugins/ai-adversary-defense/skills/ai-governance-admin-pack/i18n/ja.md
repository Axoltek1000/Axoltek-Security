<!-- translation: lang=ja source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI ガバナンス管理パック（`ai-governance-admin-pack`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

記入式のテンプレートは `docs/templates/` にあります（索引：`docs/templates/ADMIN-PACK.md`）。この
スキルは、ユーザーがテンプレートを選び、組織に合わせ、進捗を追跡するのを手伝います。文書を書くだけで、
システムを変更することは決してありません。

## ルール

- **整合であり、認証ではありません。** 作成するすべての文書と対応表に、そのことを明記してください。
  ユーザーに「準拠している」「認証済み」と決して伝えないでください。
- テンプレートは、わかりやすい言葉で書かれた出発点です。採用の前に法務／プライバシー／人事のレビューを
  勧め、規制当局や顧客への通知についてもそのように伝えてください。
- プレースホルダー（`[[...]]`）は、ユーザーから提供された事実だけで埋めてください。不明な点は
  プレースホルダーのまま残し、最後に一覧にします。名前、数値、期限を決してでっち上げないでください。
- 通知の期限は法的な義務です。侵害通知の時計のテンプレートを案内し、法律顧問に確認するようユーザーに
  伝えてください。

## 組織プロファイルでテンプレートを選ぶ

`tools/axoltek/profiles.py`（`get_profile(id)["adminPack"]`）を使います。

| プロファイル | 最初に使うもの |
|---|---|
| home | AI の利用規定、秘密情報、ディープフェイク対策の折り返し電話 |
| small-office | 上記に加え、MSP／RMM のアクセス、ClickFix のチェックリスト |
| smb, msp, enterprise, regulated | パック全体：`policies/`、`tabletops/`、`comms/` |

## ギャップを文書に対応付ける

| 指摘事項／ギャップ | テンプレート |
|---|---|
| ワイルドカードの MCP ツール、バージョンを固定していない MCP サーバー、リポジトリ内のエージェントのフック（C14） | `policies/ai-agent-mcp-governance.md`、机上演習 3 |
| 漏えいした AI やクラウドのキー、利用額の上限なし（C13） | `policies/secrets-and-api-key-management.md`、机上演習 2 |
| KEV／境界機器へのパッチ適用の遅れ（C02、C03） | `policies/vulnerability-sla-policy.md`、`policies/poc-handling-policy.md`、机上演習 4 |
| フィッシング耐性のある MFA を使っていない管理者（C06、C08） | `policies/privileged-access.md`、机上演習 1 |
| 電話をかけてきた人の申告だけでヘルプデスクがリセットする、ディープフェイクのリスク（C15） | `comms/helpdesk-identity-verification.md`、`comms/deepfake-callback-protocol.md`、机上演習 5 |
| ClickFix／コマンドを貼り付けさせる誘導（C15） | `comms/clickfix-endpoint-controls-checklist.md` |
| サーバーの外向き通信が無制限、不明なプロセスによる AI の API の利用（C10、C12） | `policies/egress-policy.md` |
| 第三者／RMM のアクセス（C06） | `policies/msp-rmm-third-party-access.md` |
| 到達可能でテストされていないバックアップ（C19） | 机上演習 6 |
| 脆弱性の報告窓口がない | `policies/vulnerability-disclosure-policy.md`、`policies/security.txt.sample` |
| 封じ込めまでの時間が長い（C16） | 机上演習 1 と `tabletops/README.md` の採点 |

## 管理策の対応表

`tools/axoltek/governance/crosswalk.py` を使います：`controls_for_counter("C14")`、
`controls_for_check("F-INJECTION-PROBE")`、`build_ai_compliance_rows(report_model)`。カタログは
`data/controls/` にあり、各管理策には `confidence`（`high`、`medium`、`unverified`）があります。
`medium` と `unverified` の対応付けは、そのラベルを付けて示してください。

## 机上演習の実施

`docs/templates/tabletops/README.md` に従います：RACI、状況付与（インジェクト）のタイミング、0〜2 の
採点、検知／判断／封じ込めまでの時間。机上演習は話し合いだけで、稼働中のシステムに触れることは決して
ありません。

## フレームワークと監査人向け証拠パック

AI ガバナンスのカタログ（NIST AI RMF、ISO/IEC 42001、OWASP LLM Top 10、OWASP Agentic Threats、
MITRE ATLAS、Google SAIF、NZ PSR）は、`build_ai_compliance_rows` を通じてレポートの AI コンプライ
アンスの行に反映されます。NZ PSR を除き、これらはレポートのフレームワークのギャップビューのキーでは
**ありません**。そこで選べるのは一般的なフレームワークだけです（たとえば ISO-27001-2022、SOC2-TSC、
PCI-DSS-4.0.1、NIST-CSF-2.0、NZ-PSR、GDPR）。ユーザーが「ISO 42001 のギャップビュー」を求めた場合は、
このことを説明し、代わりに AI コンプライアンスの行と、対応するポリシーのテンプレートを提案して
ください。

監査人が証明を求めたときは、ユーザーに監査人向け証拠パックを案内してください。パックには、スコープと
許可の記録、チェックをどのように行ったか、選んだフレームワークに対応付けた指摘事項、そして後からの変更を
検知できるよう証拠ファイルのフィンガープリントが含まれます。これは改ざんを検知できる引き渡しであり、
**監査意見や認証ではありません**。証拠ファイル（個人データを含むことがあります）は既定では含まれません。
監査人がそれを必要とし、ユーザーが共有を許されている場合にだけ、`--include-evidence`（および許可の
文書には `--include-authorization-doc`）で追加してください。

## Axoltek で実行する

**Tier：** Tier 1。テンプレートの選択と記入、机上演習の実施が、稼働中のシステムに触れることは決して
ありません。テンプレートを代わりに記入してくれる GUI のカードはありません。この部分は **方法論のみで、
組み込みの自動化はありません**（テンプレートは `docs/templates/` にあります）。

**GUI での操作**（GUI は `tools/easy-run.ps1` で起動します）：

| 内容 | カード > ラベル | help id（`data-help`） |
|---|---|---|
| 組織プロファイル（最初に使うテンプレートを決めます） | AI 攻撃者への防御 > 組織プロファイル | `aad.profile` |
| レポートが指摘事項を対応付けるフレームワーク | 04 · 成果物 & エグゼクティブハブ > レポートに含めるフレームワーク | `frameworks` |
| 監査人向けパックを作成する | 04 · 成果物 & エグゼクティブハブ > レポートに含めるフレームワーク > 監査人向け証拠パック | `auditorpack` |
| 取締役会と規制当局向けのレポート版 | AI 攻撃者への防御 > 読み手別のレポート版 | `aad.variants` |

**CLI**（リポジトリのルートから、PowerShell では `$env:PYTHONPATH='tools'`、bash では
`PYTHONPATH=tools` を設定した後に実行）：

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` は、人がレビューするための対応付けの候補を提案するだけで、チェックの対応表を自分で
変更することは決してありません。

**結果の保存先：** 記入した文書は、ユーザーがポリシーを保管している場所に置きます（ポリシーは
エンゲージメントより長く使われるため、エンゲージメントの外のフォルダを勧めてください）。AI コンプライ
アンスの行は `report/posture-report.html` に、パックは `report/auditor-evidence-pack.zip` に、
プロファイルの選択はエンゲージメントフォルダの `org-profile.json` にあります（`scope.json` には決して
保存しません）。

**確認方法：** 記入した各文書で、残っている `[[...]]` のプレースホルダーを検索し、ユーザーのために一覧に
します。レポートでは、すべての `medium` または `unverified` の対応付けにそのラベルが付いていることを
確認します。テンプレートと対応表のテストは
`python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`
で実行します。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
<!-- labels:end -->
